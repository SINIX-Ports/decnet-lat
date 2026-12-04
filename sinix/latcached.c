/*
 * latcached.c - LAT node-cache daemon for SINIX / Reliant UNIX.
 *
 * Opens its own DLPI stream on the interface (bind ethertype 0x6004 +
 * the LAT multicast 09:00:2B:00:00:0F), listens passively to the service
 * announcements of every LAT node on the wire and keeps a persistent
 * cache (service / node / MAC / rating / last-seen) in a flat file
 * (default /var/decnet/nodecache). latcli reads that file at start-up so
 * it can open a circuit WITHOUT first waiting for an announcement.
 *
 * It runs beside DECnet (dnhost, 0x6003), IP and the gateway (latgwd,
 * 0x6004): SVR4 DLPI fans an inbound multicast out to every stream bound
 * to the same SAP, so this third 0x6004 bind steals nothing (verified on
 * the PCD-5T: two extra probe streams saw the identical announcements).
 *
 * Usage: latcached [-i iface] [-f cachefile] [-m maxentries]
 *                  [-S saveinterval_s] [-v]
 *        (root; defaults: -i wd0 -f /var/decnet/nodecache -m 1024 -S 30)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/dlpi.h>
#include "dlprim.h"
#include <stropts.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lat.h"
#include "latcache.h"

#define DLPI_DIR  "/dev/dlpi/"

static int fd = -1;
static unsigned char mymac[6];
static volatile sig_atomic_t stop;
static char dlbuf[2048];
static unsigned long last_tick;
static FILE *logf;

static const char *g_file = "/var/decnet/nodecache";
static int g_dirty;

/* ---------------- DLPI helpers (as in latgw/latcli) ---------------- */

static unsigned long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, (struct timezone *)0);
    return (unsigned long)tv.tv_sec * 1000 + (unsigned long)(tv.tv_usec / 1000);
}
static int dl_put(void *buf, int len, int hipri)
{
    struct strbuf ctl;
    ctl.maxlen = 0; ctl.len = len; ctl.buf = (char *)buf;
    return putmsg(fd, &ctl, (struct strbuf *)0, hipri ? RS_HIPRI : 0);
}
static int dl_getack(void)
{
    struct strbuf ctl;
    int flags = 0;
    ctl.maxlen = (int)sizeof dlbuf; ctl.len = 0; ctl.buf = dlbuf;
    if (getmsg(fd, &ctl, (struct strbuf *)0, &flags) < 0) return -1;
    return ctl.len;
}
static ulong dl_prim(void) { return DL_PRIM(dlbuf); }
static void dl_errmsg(const char *what)
{
    if (dl_prim() == DL_ERROR_ACK) {
        dl_error_ack_t *e = (dl_error_ack_t *)dlbuf;
        fprintf(stderr, "%s: DLPI err %lu (unix %lu)\n", what,
                (unsigned long)e->dl_errno, (unsigned long)e->dl_unix_errno);
    } else {
        fprintf(stderr, "%s: unexpected primitive 0x%lx\n", what,
                (unsigned long)dl_prim());
    }
}
static int dl_info(ulong *style)
{
    dl_info_req_t q;
    dl_info_ack_t *ia;
    q.dl_primitive = DL_INFO_REQ;
    if (dl_put(&q, sizeof q, 1) < 0) return -1;
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_INFO_ACK) { dl_errmsg("DL_INFO"); return -1; }
    ia = (dl_info_ack_t *)dlbuf;
    if (style) *style = ia->dl_provider_style;
    return 0;
}
static int dl_attach(ulong ppa)
{
    dl_attach_req_t a;
    a.dl_primitive = DL_ATTACH_REQ; a.dl_ppa = ppa;
    if (dl_put(&a, sizeof a, 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_OK_ACK) { dl_errmsg("DL_ATTACH"); return -1; }
    return 0;
}
static int dl_bind(ulong sap)
{
    dl_bind_req_t b;
    memset(&b, 0, sizeof b);
    b.dl_primitive = DL_BIND_REQ;
    b.dl_sap = sap;
    b.dl_service_mode = DL_CLDLS;
    if (dl_put(&b, sizeof b, 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_BIND_ACK) { dl_errmsg("DL_BIND"); return -1; }
    return 0;
}
static int dl_physaddr(unsigned char *out)
{
    dl_phys_addr_req_t p;
    dl_phys_addr_ack_t *pa;
    p.dl_primitive = DL_PHYS_ADDR_REQ;
    p.dl_addr_type = DL_CURR_PHYS_ADDR;
    if (dl_put(&p, sizeof p, 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_PHYS_ADDR_ACK) { dl_errmsg("DL_PHYS_ADDR"); return -1; }
    pa = (dl_phys_addr_ack_t *)dlbuf;
    memcpy(out, dlbuf + pa->dl_addr_offset, 6);
    return 0;
}
static int dl_enabmulti(const unsigned char *mac)
{
    char b[sizeof(dl_enabmulti_req_t) + 8];
    dl_enabmulti_req_t *m = (dl_enabmulti_req_t *)b;
    m->dl_primitive = DL_ENABMULTI_REQ;
    m->dl_addr_length = 6;
    m->dl_addr_offset = (ulong)sizeof(dl_enabmulti_req_t);
    memcpy(b + sizeof(dl_enabmulti_req_t), mac, 6);
    if (dl_put(b, (int)(sizeof(dl_enabmulti_req_t) + 6), 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    return dl_prim() == DL_OK_ACK ? 0 : -1;
}

static void drain_dlpi(void)
{
    struct strbuf ctl, dat;
    static char cbuf[256];
    static unsigned char dbuf[1600];
    int flags;

    for (;;) {
        ctl.maxlen = (int)sizeof cbuf; ctl.len = 0; ctl.buf = cbuf;
        dat.maxlen = (int)sizeof dbuf; dat.len = 0; dat.buf = (char *)dbuf;
        flags = 0;
        if (getmsg(fd, &ctl, &dat, &flags) < 0) break;
        if (ctl.len >= DL_PRIMLEN && DL_PRIM(cbuf) == DL_UNITDATA_IND) {
            dl_unitdata_ind_t *ind = (dl_unitdata_ind_t *)cbuf;
            unsigned char *d = (unsigned char *)cbuf + ind->dl_dest_addr_offset;
            unsigned char *s = (unsigned char *)cbuf + ind->dl_src_addr_offset;
            if (dat.len > 0)
                lat_input(s, d, dbuf, (unsigned)dat.len);
        }
    }
}

/* ---------------- lat_env callbacks ---------------- */

static void l_send(void *ctx, const unsigned char *dst, const unsigned char *payload, unsigned len)
{
    (void)ctx; (void)dst; (void)payload; (void)len;   /* passive: never sends */
}
static void l_data(void *ctx, int sid, const unsigned char *buf, unsigned len)
{
    (void)ctx; (void)sid; (void)buf; (void)len;
}
static void l_event(void *ctx, int sid, int ev, int reason)
{
    (void)ctx; (void)sid; (void)ev; (void)reason;
}
static void l_log(void *ctx, const char *msg)
{
    (void)ctx;
    if (logf) { fprintf(logf, "%s\n", msg); fflush(logf); }
}

/* a service announcement was heard: stamp it into the cache with now */
static void l_seen(void *ctx, const char *name, const char *node,
                   const unsigned char *mac, int rating, const char *ident)
{
    (void)ctx;
    if (latcache_touch(name, node, mac, rating, ident, (unsigned long)time((time_t *)0)))
        g_dirty = 1;
}

static void on_signal(int sig) { (void)sig; stop = 1; }

int main(int argc, char **argv)
{
    static unsigned char lat_mcast[6] = {0x09,0x00,0x2b,0x00,0x00,0x0f};
    struct lat_env e;
    const char *iface = "wd0";
    char path[64];
    ulong style = 0;
    int verbose = 0, fl, i, maxentries = 1024, savint = 30, loaded;
    unsigned long last_save;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-i") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc) g_file = argv[++i];
        else if (!strcmp(argv[i], "-m") && i + 1 < argc) maxentries = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-S") && i + 1 < argc) savint = atoi(argv[++i]);
        else {
            fprintf(stderr, "usage: %s [-i iface] [-f cachefile] [-m max] [-S saveint_s] [-v]\n", argv[0]);
            return 2;
        }
    }
    if (savint < 1) savint = 1;

    strcpy(path, DLPI_DIR);
    strncat(path, iface, sizeof path - strlen(path) - 1);
    fd = open(path, O_RDWR);
    if (fd < 0) { perror(path); return 1; }
    if (dl_info(&style) < 0) return 1;
    if (style == DL_STYLE2 && dl_attach(0) < 0) return 1;
    if (dl_bind(LAT_ETHERTYPE) < 0) return 1;
    if (dl_physaddr(mymac) < 0) return 1;
    dl_enabmulti(lat_mcast);
    fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    if (verbose) logf = fopen("/tmp/latcached.log", "w");

    latcache_init(maxentries);
    loaded = latcache_load(g_file);     /* <0 = no file yet, that is fine */

    memset(&e, 0, sizeof e);
    e.send_frame = l_send;
    e.data = l_data;
    e.event = l_event;
    e.log = l_log;
    e.service_seen = l_seen;
    e.verbose = verbose;
    memcpy(e.mac, mymac, 6);
    strcpy(e.node, "SINIX");
    strcpy(e.ident, "SINIX LAT node cache");
    lat_init(&e, (unsigned)(time((time_t *)0) ^ (getpid() << 4)));

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    last_tick = now_ms();
    last_save = now_ms();

    fprintf(stderr, "latcached: listening on %s, cache %s (max %d, loaded %d, save every %ds)\n",
            iface, g_file, maxentries, loaded < 0 ? 0 : loaded, savint);

    while (!stop) {
        struct pollfd pf;
        unsigned long t;
        int r;

        pf.fd = fd; pf.events = POLLIN; pf.revents = 0;
        r = poll(&pf, 1, 500);
        if (r > 0 && (pf.revents & POLLIN))
            drain_dlpi();

        t = now_ms();
        if (t - last_tick >= 100) { lat_tick((unsigned)(t - last_tick)); last_tick = t; }
        if (g_dirty && t - last_save >= (unsigned long)savint * 1000UL) {
            if (latcache_save(g_file) == 0) g_dirty = 0;
            last_save = t;
        }
    }

    if (g_dirty) latcache_save(g_file);     /* flush on the way out */
    if (fd >= 0) close(fd);
    fprintf(stderr, "latcached: stopped (%d entries)\n", latcache_count());
    return 0;
}
