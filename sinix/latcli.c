/*
 * latcli.c - SINIX / Reliant UNIX LAT terminal client over DLPI raw Ethernet
 * (ethertype 0x6004), using Torsten Bülck's portable lat.c core. Connects to a
 * LAT service (VAX/VMS, DEC terminal server, Cisco LAT, ...) and runs an
 * interactive terminal session. Opens a SECOND DLPI stream on the interface
 * (bind 0x6004) alongside DECnet/IP - it only reads the station MAC, it does
 * not change it, so no DL_BUSY.
 *
 * Usage: latcli [-i iface] [-v] <SERVICE> [port]      (run as root; ^] quits)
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
#include <termios.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lat.h"
#include "latcache.h"

#define DLPI_DIR    "/dev/dlpi/"
#define DEFAULT_IF  "wd0"
#define ESC_CHAR    0x1d          /* Ctrl-]  quits locally */
#define DECNET_DEF  "/etc/default/decnet"

static int fd = -1;
static unsigned char mymac[6];
static volatile sig_atomic_t stop;
static char dlbuf[2048];
static unsigned long last_tick;

static int sid = -1, sess_up, sess_down, sess_reason;
static struct termios saved_tio;
static int tio_raw;

/* ---------------- DLPI helpers ---------------- */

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

static void dl_err(const char *what)
{
    if (dl_prim() == DL_ERROR_ACK) {
        dl_error_ack_t *e = (dl_error_ack_t *)dlbuf;
        fprintf(stderr, "%s: DLPI err %lu (unix %lu)\n", what,
                (unsigned long)e->dl_errno, (unsigned long)e->dl_unix_errno);
    } else {
        fprintf(stderr, "%s: unexpected primitive 0x%lx\n", what, (unsigned long)dl_prim());
    }
}

static int dl_info(ulong *style)
{
    dl_info_req_t q;
    dl_info_ack_t *ia;
    q.dl_primitive = DL_INFO_REQ;
    if (dl_put(&q, sizeof q, 1) < 0) return -1;
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_INFO_ACK) { dl_err("DL_INFO"); return -1; }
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
    if (dl_prim() != DL_OK_ACK) { dl_err("DL_ATTACH"); return -1; }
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
    if (dl_prim() != DL_BIND_ACK) { dl_err("DL_BIND"); return -1; }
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
    if (dl_prim() != DL_PHYS_ADDR_ACK) { dl_err("DL_PHYS_ADDR"); return -1; }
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

/* send one 0x6004 frame; pad payload to the 46-byte Ethernet min SDU */
static void send_eth(unsigned type, const unsigned char *dst, const unsigned char *payload, unsigned len)
{
    char cb[sizeof(dl_unitdata_req_t) + 8];
    dl_unitdata_req_t *u = (dl_unitdata_req_t *)cb;
    unsigned char *da = (unsigned char *)(cb + sizeof(dl_unitdata_req_t));
    unsigned char fb[1600];
    struct strbuf ctl, dat;
    unsigned n;

    if (fd < 0 || len > sizeof fb) return;
    memcpy(fb, payload, len);
    n = len;
    while (n < 46) fb[n++] = 0;
    memset(cb, 0, sizeof cb);
    u->dl_primitive = DL_UNITDATA_REQ;
    u->dl_dest_addr_length = 8;
    u->dl_dest_addr_offset = (ulong)sizeof(dl_unitdata_req_t);
    memcpy(da, dst, 6);
    da[6] = (unsigned char)(type >> 8);
    da[7] = (unsigned char)type;
    ctl.maxlen = 0; ctl.len = (int)(sizeof(dl_unitdata_req_t) + 8); ctl.buf = cb;
    dat.maxlen = 0; dat.len = (int)n; dat.buf = (char *)fb;
    if (putmsg(fd, &ctl, &dat, 0) < 0) perror("putmsg DL_UNITDATA_REQ");
}

/* ---------------- lat_env callbacks ---------------- */

static void l_send(void *ctx, const unsigned char *dst, const unsigned char *payload, unsigned len)
{
    (void)ctx;
    send_eth(LAT_ETHERTYPE, dst, payload, len);
}

static void l_data(void *ctx, int s, const unsigned char *buf, unsigned len)
{
    (void)ctx; (void)s;
    if (len) write(1, buf, (size_t)len);     /* session output -> our terminal */
}

static void l_event(void *ctx, int s, int ev, int reason)
{
    (void)ctx;
    if (s != sid) return;
    if (ev == LAT_EV_UP) sess_up = 1;
    else { sess_down = 1; sess_reason = reason; }
}

static FILE *logf;
static void l_log(void *ctx, const char *msg)
{
    (void)ctx;
    if (logf) { fprintf(logf, "%s\n", msg); fflush(logf); }  /* to a file, never the live session */
}

/* drain received 0x6004 frames into lat_input(), then drive lat_tick() */
static void pump(int timeout_ms)
{
    struct pollfd pfd;
    struct strbuf ctl, dat;
    static char cbuf[256];
    static unsigned char dbuf[1600];
    unsigned long t;
    int r, flags;

    if (fd >= 0) {
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        r = poll(&pfd, 1, timeout_ms > 100 ? 100 : timeout_ms);
        if (r > 0 && (pfd.revents & POLLIN)) {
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
    }
    t = now_ms();
    if (t - last_tick >= 100) {
        lat_tick((unsigned)(t - last_tick));
        last_tick = t;
    }
}

static void on_signal(int sig) { (void)sig; stop = 1; }

static void raw_mode(void)
{
    struct termios t;
    if (!isatty(0)) return;
    if (tcgetattr(0, &saved_tio) < 0) return;
    t = saved_tio;
    t.c_iflag &= ~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    t.c_oflag &= ~OPOST;
    t.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSANOW, &t) == 0) tio_raw = 1;
}

static void cooked_mode(void)
{
    if (tio_raw) { tcsetattr(0, TCSANOW, &saved_tio); tio_raw = 0; }
}

/* Node name per DECnet Phase IV rule (LAT itself allows up to 16, but the
   name doubles as DECnet node name): letters+digits only, uppercased, max 6 */
static void sanitize_node(char *dst, const char *src)
{
    int o = 0;
    while (*src && o < 6) {
        unsigned char c = (unsigned char)*src++;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            dst[o++] = (char)c;
    }
    dst[o] = 0;
    if (o == 0) strcpy(dst, "SINIX");
}

/* node-cache settings, defaults then overridden by /etc/default/decnet */
struct nccfg {
    int  on;
    int  wait;          /* seconds to listen when the cache misses */
    int  max;
    char file[200];
    char iface[32];
};

/* trim leading/trailing blanks and a single pair of surrounding quotes */
static char *trim(char *s)
{
    char *e;
    while (*s == ' ' || *s == '\t') s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' || e[-1] == '\r'))
        *--e = 0;
    if (e - s >= 2 && ((s[0] == '"' && e[-1] == '"') || (s[0] == '\'' && e[-1] == '\''))) {
        e[-1] = 0; s++;
    }
    return s;
}

/* read nodecache* / latcli_wait / iface from the central /etc/default/decnet */
static void read_defaults(struct nccfg *c)
{
    FILE *f;
    char line[256];

    c->on = 1; c->wait = 30; c->max = 1024;
    strcpy(c->file, "/var/decnet/nodecache");
    strcpy(c->iface, DEFAULT_IF);

    f = fopen(DECNET_DEF, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        char *k, *v;
        if (line[0] == '#') continue;
        v = strchr(line, '=');
        if (!v) continue;
        *v++ = 0;
        k = trim(line);
        v = trim(v);
        if (!strcmp(k, "nodecache"))           c->on = !strcmp(v, "yes");
        else if (!strcmp(k, "nodecache_file")) { if (*v) { strncpy(c->file, v, sizeof c->file - 1); c->file[sizeof c->file - 1] = 0; } }
        else if (!strcmp(k, "nodecache_max"))  { if (*v) c->max = atoi(v); }
        else if (!strcmp(k, "latcli_wait"))    { if (*v) c->wait = atoi(v); }
        else if (!strcmp(k, "iface")) {
            v[strcspn(v, " \t#")] = 0;
            if (*v && strlen(v) < sizeof c->iface) strcpy(c->iface, v);
        }
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    static unsigned char lat_mcast[6] = {0x09,0x00,0x2b,0x00,0x00,0x0f};
    struct lat_env e;
    struct nccfg cf;
    const char *iface, *service = 0, *port = "SINIX", *nodename = "SINIX";
    char path[64];
    ulong style = 0;
    int verbose = 0, fl, i, nloaded = -1;
    unsigned long t0;

    read_defaults(&cf);         /* central config; CLI flags override below */
    iface = cf.iface;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-i") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "-N") && i + 1 < argc) nodename = argv[++i];
        else if (!strcmp(argv[i], "-c") && i + 1 < argc) { strncpy(cf.file, argv[++i], sizeof cf.file - 1); cf.file[sizeof cf.file - 1] = 0; }
        else if (!strcmp(argv[i], "-w") && i + 1 < argc) cf.wait = atoi(argv[++i]);
        else if (!service) service = argv[i];
        else port = argv[i];
    }
    if (!service) {
        fprintf(stderr, "usage: %s [-i iface] [-N node] [-c cachefile] [-w waitsecs] [-v] <SERVICE> [port]   (root; ^] quits)\n", argv[0]);
        return 2;
    }
    if (cf.wait < 0) cf.wait = 0;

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

    memset(&e, 0, sizeof e);
    e.send_frame = l_send;
    e.data = l_data;
    e.event = l_event;
    if (verbose) logf = fopen("/tmp/latcli.log", "w");
    e.log = l_log;
    e.verbose = verbose;
    memcpy(e.mac, mymac, 6);
    sanitize_node(e.node, nodename);
    strcpy(e.ident, "SINIX LAT client");
    lat_init(&e, (unsigned)(time((time_t *)0) ^ (getpid() << 4)));

    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);          /* terminal gone: end the circuit properly */
    signal(SIGTERM, on_signal);
    last_tick = now_ms();

    /* seed the service table from the persistent node cache, so a known
       service can be reached at once, without waiting for an announcement */
    if (cf.on) {
        const struct nc_entry *ce;
        latcache_init(cf.max);
        nloaded = latcache_load(cf.file);
        for (i = 0; (ce = latcache_get(i)); i++)
            lat_cache_put(ce->service, ce->node, ce->mac, ce->rating, ce->ident);
        if (logf) fprintf(logf, "node cache %s: %d entries\n", cf.file, nloaded < 0 ? 0 : nloaded);
    }

    if (lat_find_service(service)) {
        fprintf(stderr, "service %s from cache\r\n", service);     /* fast path */
    } else {
        fprintf(stderr, "service %s not in cache, listening %ds for an announcement ...\r\n",
                service, cf.wait);
        t0 = now_ms();
        while (!lat_find_service(service) && now_ms() - t0 < (unsigned long)cf.wait * 1000UL && !stop)
            pump(500);
    }
    if (!lat_find_service(service)) {
        fprintf(stderr, "latcli: service '%s' not found (cache miss, no announcement within %ds)\r\n",
                service, cf.wait);
        return 1;
    }

    sid = lat_connect(service, port);
    if (sid < 0) {
        fprintf(stderr, "connect to %s: %s\r\n", service, lat_reason_text(-sid));
        return 1;
    }
    t0 = now_ms();
    while (!sess_up && !sess_down && now_ms() - t0 < 15000UL && !stop)
        pump(100);
    if (!sess_up) {
        fprintf(stderr, "no session (%s)\r\n", sess_down ? lat_reason_text(sess_reason) : "timeout");
        return 1;
    }

    fprintf(stderr, "[connected to %s -- Ctrl-] to quit]\r\n", service);
    raw_mode();
    while (!sess_down && !stop) {
        struct pollfd pk;
        unsigned char kb[256];
        int n, j, quit = 0;

        pump(50);
        pk.fd = 0; pk.events = POLLIN; pk.revents = 0;
        if (poll(&pk, 1, 0) > 0 && (pk.revents & POLLIN)) {
            n = (int)read(0, kb, sizeof kb);
            if (n <= 0) break;
            for (j = 0; j < n; j++)
                if (kb[j] == ESC_CHAR) { quit = 1; break; }
            if (j > 0) lat_write(sid, kb, (unsigned)j);
            if (quit) break;
        }
    }
    cooked_mode();

    if (!sess_down) {
        lat_disconnect(sid);
        t0 = now_ms();
        while (!sess_down && now_ms() - t0 < 3000UL)
            pump(100);
    }
    fprintf(stderr, "\n[session ended: %s]\n",
            sess_down ? lat_reason_text(sess_reason) : "local");
    lat_shutdown();
    if (fd >= 0) close(fd);
    return 0;
}
