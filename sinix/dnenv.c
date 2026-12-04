/*
 * dnenv.c (SINIX / Reliant UNIX, SVR4 DLPI) - environment for the portable
 * DECnet core, using the DLPI STREAMS provider /dev/dlpi/<if> instead of a
 * Linux AF_PACKET socket. C89; builds with the native SINIX cc or gcc.
 *
 * DECnet needs the station MAC AA-00-04-00-xx-xx. We set it with
 * DL_SET_PHYS_ADDR (needs root). Without root we fall back to DL_PROMISCON
 * for receive and warn that transmitted frames keep the card's MAC.
 *
 * Port of the Linux dnenv.c by Torsten Bülck.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/dlpi.h>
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

#include "dnenv.h"

#define DLPI_DIR    "/dev/dlpi/"
#define DEFAULT_IF  "wd0"

static int fd = -1;
static unsigned char mymac[6];
static int have_decnet_mac;             /* DL_SET_PHYS_ADDR succeeded */
static volatile sig_atomic_t stop;
static unsigned long last_tick;
static void (*other_input)(const unsigned char *, const unsigned char *,
                           const unsigned char *, unsigned);
static unsigned other_type;
static dn_u16 static_router;

static char dlbuf[2048];                /* DLPI control-message scratch */
static char g_path[64];                 /* DLPI node of the interface */

/* (SINIX) extra streams for other ethertypes (MOP), and frame counters */
#define MAXEXTRA 4
static struct extra {
    int fd;
    unsigned type;
    void (*input)(const unsigned char *src, const unsigned char *dst,
                  const unsigned char *payload, unsigned len);
} xs[MAXEXTRA];
static int nxs;
static struct dnenv_counters cnt;          /* all streams (line) */
static struct dnenv_counters ccnt;         /* DECnet only (circuit) */

/* extra file descriptors for the event loop (CTERM gateway telnet sockets) */
#define MAXWATCH 32
static struct {
    int fd;                             /* -1 = free */
    int (*want)(void *u);               /* poll this fd now? (backpressure) */
    void (*ready)(void *u);             /* readable / hangup / error */
    void *u;
} watch[MAXWATCH];
static int watch_init;

static void deliver(const unsigned char *src, const unsigned char *dst,
                    const unsigned char *payload, unsigned len);

static unsigned long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, (struct timezone *)0);
    return (unsigned long)tv.tv_sec * 1000 + (unsigned long)(tv.tv_usec / 1000);
}

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

int dnenv_stopped(void)
{
    return stop;
}

/* ---- DLPI primitive helpers --------------------------------------------- */

static int dl_put(void *buf, int len, int hipri)
{
    struct strbuf ctl;
    ctl.maxlen = 0;
    ctl.len = len;
    ctl.buf = (char *)buf;
    return putmsg(fd, &ctl, (struct strbuf *)0, hipri ? RS_HIPRI : 0);
}

static int dl_getack(void)
{
    struct strbuf ctl;
    int flags = 0;
    ctl.maxlen = (int)sizeof dlbuf;
    ctl.len = 0;
    ctl.buf = dlbuf;
    if (getmsg(fd, &ctl, (struct strbuf *)0, &flags) < 0)
        return -1;
    return ctl.len;
}

static ulong dl_prim(void) { return ((ulong *)dlbuf)[0]; }

static void dl_errmsg(const char *what)
{
    if (dl_prim() == DL_ERROR_ACK) {
        dl_error_ack_t *e = (dl_error_ack_t *)dlbuf;
        fprintf(stderr, "%s: DLPI err %lu (unix %lu)\n", what,
                (unsigned long)e->dl_errno, (unsigned long)e->dl_unix_errno);
    } else {
        fprintf(stderr, "%s: unexpected DLPI primitive 0x%lx\n",
                what, (unsigned long)dl_prim());
    }
}

static int dl_info(ulong *style)
{
    dl_info_req_t q;
    dl_info_ack_t *ia;
    q.dl_primitive = DL_INFO_REQ;
    if (dl_put(&q, sizeof q, 1) < 0) return -1;       /* INFO_REQ = M_PCPROTO */
    if (dl_getack() < 0) return -1;
    if (dl_prim() != DL_INFO_ACK) { dl_errmsg("DL_INFO"); return -1; }
    ia = (dl_info_ack_t *)dlbuf;
    if (style) *style = ia->dl_provider_style;
    return 0;
}

static int dl_attach(ulong ppa)
{
    dl_attach_req_t a;
    a.dl_primitive = DL_ATTACH_REQ;
    a.dl_ppa = ppa;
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

static int dl_setphys(const unsigned char *mac)
{
    char b[sizeof(dl_set_phys_addr_req_t) + 8];
    dl_set_phys_addr_req_t *s = (dl_set_phys_addr_req_t *)b;
    s->dl_primitive = DL_SET_PHYS_ADDR_REQ;
    s->dl_addr_length = 6;
    s->dl_addr_offset = (ulong)sizeof(dl_set_phys_addr_req_t);
    memcpy(b + sizeof(dl_set_phys_addr_req_t), mac, 6);
    if (dl_put(b, (int)(sizeof(dl_set_phys_addr_req_t) + 6), 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    return dl_prim() == DL_OK_ACK ? 0 : -1;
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

static int dl_promiscon(ulong level)
{
    dl_promiscon_req_t p;
    p.dl_primitive = DL_PROMISCON_REQ;
    p.dl_level = level;
    if (dl_put(&p, sizeof p, 0) < 0) return -1;
    if (dl_getack() < 0) return -1;
    return dl_prim() == DL_OK_ACK ? 0 : -1;
}

/* ---- transmit ----------------------------------------------------------- */

static void send_eth(unsigned type, const dn_u8 *dst, const dn_u8 *payload, unsigned len)
{
    char cb[sizeof(dl_unitdata_req_t) + 8];
    dl_unitdata_req_t *u = (dl_unitdata_req_t *)cb;
    unsigned char *da = (unsigned char *)(cb + sizeof(dl_unitdata_req_t));
    unsigned char fb[1600];
    struct strbuf ctl, dat;
    unsigned n;

    if (fd < 0 || len > sizeof fb)
        return;
    /* The DLPI provider enforces min_sdu (46 on Ethernet); the core leaves
       padding to the link layer, so pad short frames here. */
    memcpy(fb, payload, len);
    n = len;
    while (n < 46)
        fb[n++] = 0;
    memset(cb, 0, sizeof cb);
    u->dl_primitive = DL_UNITDATA_REQ;
    u->dl_dest_addr_length = 8;                        /* 6 MAC + 2 SAP */
    u->dl_dest_addr_offset = (ulong)sizeof(dl_unitdata_req_t);
    memcpy(da, dst, 6);
    da[6] = (unsigned char)(type >> 8);
    da[7] = (unsigned char)type;
    ctl.maxlen = 0;
    ctl.len = (int)(sizeof(dl_unitdata_req_t) + 8);
    ctl.buf = cb;
    dat.maxlen = 0;
    dat.len = (int)n;
    dat.buf = (char *)fb;
    {
        int i, sfd = fd;
        for (i = 0; i < nxs; i++)
            if (xs[i].type == type) sfd = xs[i].fd;
        if (putmsg(sfd, &ctl, &dat, 0) < 0)
            perror("putmsg DL_UNITDATA_REQ");
        else {
            cnt.tx_frames++;
            cnt.tx_bytes += n;
            if (type == DN_ETHERTYPE) { ccnt.tx_frames++; ccnt.tx_bytes += n; }
        }
    }
}

static void send_frame(void *ctx, const dn_u8 *dst, const dn_u8 *payload, unsigned len)
{
    (void)ctx;
    send_eth(DN_ETHERTYPE, dst, payload, len);
}

void dnenv_other(unsigned type, void (*input)(const unsigned char *src,
                 const unsigned char *dst, const unsigned char *payload, unsigned len))
{
    other_type = type;
    other_input = input;
}

void dnenv_send(unsigned type, const unsigned char *dst, const unsigned char *payload,
                unsigned len)
{
    send_eth(type, dst, payload, len);
}

void dnenv_mac(unsigned char *mac)
{
    memcpy(mac, mymac, 6);
}

/* ---- core environment --------------------------------------------------- */

static void *xalloc(void *ctx, unsigned n) { (void)ctx; return malloc(n); }
static void xfree(void *ctx, void *p) { (void)ctx; free(p); }

static void logmsg(void *ctx, int level, const char *msg)
{
    struct timeval tv;
    struct tm *tm;
    (void)ctx;
    (void)level;
    gettimeofday(&tv, (struct timezone *)0);
    tm = localtime(&tv.tv_sec);
    fprintf(stderr, "%02d:%02d:%02d.%03ld %s\n", tm->tm_hour, tm->tm_min, tm->tm_sec,
            (long)(tv.tv_usec / 1000), msg);
}

void dnenv_set_router(dn_u16 addr)
{
    static_router = addr;
}

int dn_aton(const char *s, dn_u16 *out)
{
    unsigned a, n;
    char c;
    if (sscanf(s, "%u.%u%c", &a, &n, &c) != 2 || a < 1 || a > 63 || n < 1 || n > 1023)
        return -1;
    *out = (dn_u16)((a << 10) | n);
    return 0;
}

/* gateway tunnel (ChaCha20 over UDP) is not ported to the SINIX backend */
int dnenv_set_gateway(const char *linefile, const char *statefile, dn_u16 *addr)
{
    (void)linefile; (void)statefile; (void)addr;
    fprintf(stderr, "gateway mode not supported in the SINIX/DLPI backend\n");
    return -1;
}

int dnenv_open(const char *ifname, dn_u16 addr, int verbose)
{
    struct dn_env env;
    char path[64];
    ulong style = 0;
    unsigned char cardmac[6];
    int fl;

    if (!ifname)
        ifname = DEFAULT_IF;
    strcpy(path, DLPI_DIR);
    strncat(path, ifname, sizeof path - strlen(path) - 1);
    strcpy(g_path, path);
    cnt.since = ccnt.since = time((time_t *)0);

    fd = open(path, O_RDWR);
    if (fd < 0) { perror(path); return -1; }

    if (dl_info(&style) < 0) goto fail;
    if (style == DL_STYLE2 && dl_attach(0) < 0) goto fail;

    /* Set the station MAC while still UNBOUND: some DLPI providers reject
       DL_SET_PHYS_ADDR with DL_BUSY once the stream is bound. BIND follows. */
    dn_node_mac(mymac, addr);                          /* AA-00-04-00-xx-xx */
    if (getenv("DN_KEEPMAC")) {
        /* DECnet-first boot order: the station MAC was already set to the
           DECnet MAC before IP attached. Do NOT change it (would be DL_BUSY),
           only verify it. Both stacks then share the single DECnet MAC. */
        if (dl_physaddr(cardmac) == 0 && memcmp(cardmac, mymac, 6) == 0) {
            have_decnet_mac = 1;
            if (verbose)
                fprintf(stderr, "DN_KEEPMAC: station MAC already DECnet "
                        "%02x:%02x:%02x:%02x:%02x:%02x\n",
                        mymac[0], mymac[1], mymac[2], mymac[3], mymac[4], mymac[5]);
        } else {
            have_decnet_mac = 0;
            fprintf(stderr, "DN_KEEPMAC: station MAC is %02x:%02x:%02x:%02x:%02x:%02x, not the "
                    "DECnet MAC %02x:%02x:%02x:%02x:%02x:%02x - using promiscuous receive; set "
                    "the MAC before IP attaches\n",
                    cardmac[0], cardmac[1], cardmac[2], cardmac[3], cardmac[4], cardmac[5],
                    mymac[0], mymac[1], mymac[2], mymac[3], mymac[4], mymac[5]);
            dl_promiscon(DL_PROMISC_PHYS);
        }
    } else if (dl_setphys(mymac) == 0) {
        have_decnet_mac = 1;
        if (verbose)
            fprintf(stderr, "station MAC set to DECnet %02x:%02x:%02x:%02x:%02x:%02x\n",
                    mymac[0], mymac[1], mymac[2], mymac[3], mymac[4], mymac[5]);
    } else {
        ulong e = (((ulong *)dlbuf)[0] == DL_ERROR_ACK)
                      ? ((dl_error_ack_t *)dlbuf)->dl_errno : 0;
        const char *en = e == 2 ? "DL_ACCESS" : e == 21 ? "DL_BUSY" :
                         e == 18 ? "DL_NOTSUPPORTED" : "?";
        have_decnet_mac = 0;
        fprintf(stderr, "warning: DL_SET_PHYS_ADDR failed (DLPI errno %lu = %s) - using promiscuous "
                        "receive; transmitted frames keep the card MAC\n", (unsigned long)e, en);
        if (dl_physaddr(cardmac) == 0 && verbose)
            fprintf(stderr, "card MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
                    cardmac[0], cardmac[1], cardmac[2], cardmac[3], cardmac[4], cardmac[5]);
        dl_promiscon(DL_PROMISC_PHYS);
    }
    if (dl_bind(DN_ETHERTYPE) < 0) goto fail;          /* bind AFTER set_phys */
    dl_enabmulti(dn_all_endnodes);
    dl_enabmulti(dn_all_routers);

    /* non-blocking for the getmsg drain loop in dnenv_pump() */
    fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    /* DN_DAEMON: set-MAC-then-detach. The parent returns (so the init script's
       rc step completes) only AFTER DL_SET_PHYS_ADDR above has run, which makes
       the load order deterministic WITHOUT a '&' in the script. The child keeps
       the DLPI stream open, so the station MAC stays set. Parent writes the
       pidfile (it knows the child's pid) before exiting. */
    if (getenv("DN_DAEMON")) {
        int pid = fork();
        if (pid > 0) {
            const char *pf = getenv("DN_PIDFILE");
            if (pf) {
                FILE *pfp = fopen(pf, "w");
                if (pfp) { fprintf(pfp, "%d\n", pid); fclose(pfp); }
            }
            _exit(0);
        }
        if (pid == 0)
            setsid();
        /* pid < 0: fork failed -> stay in the foreground */
    }

    memset(&env, 0, sizeof env);
    env.send_frame = send_frame;
    env.alloc = xalloc;
    env.free = xfree;
    env.log = logmsg;
    env.loglevel = verbose > 1 ? DN_LOG_DEBUG : verbose ? DN_LOG_INFO : DN_LOG_ERR;
    dn_init(&env, addr);
    if (static_router)
        dn_set_router(static_router);
    dn_seed_links((dn_u16)(time((time_t *)0) ^ (getpid() << 4)));

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    /* a local client (dncopy, dnlogin ...) that ends while we write to it must
       not take dnhost down: SINIX-Z raises SIGPIPE, Reliant UNIX does not */
    signal(SIGPIPE, SIG_IGN);
    last_tick = now_ms();
    dn_tick(0);
    return 0;

fail:
    if (fd >= 0) close(fd);
    fd = -1;
    return -1;
}

/* a received frame: hand DECnet to the core, LAT to the other handler */
static void deliver(const unsigned char *src, const unsigned char *dst,
                    const unsigned char *payload, unsigned len)
{
    if (!memcmp(src, mymac, 6))                         /* our own transmit */
        return;
    if (!have_decnet_mac) {                             /* promiscuous: refilter */
        if (memcmp(dst, mymac, 6) && !(dst[0] & 1))
            return;
    }
    cnt.rx_frames++;
    cnt.rx_bytes += len;
    if (dst[0] & 1) { cnt.mc_frames++; cnt.mc_bytes += len; }
    ccnt.rx_frames++;
    ccnt.rx_bytes += len;
    if (dst[0] & 1) { ccnt.mc_frames++; ccnt.mc_bytes += len; }
    dn_input(src, dst, payload, len);
}

int dnenv_watch(int wfd, int (*want)(void *u), void (*ready)(void *u), void *u)
{
    int i;

    if (!watch_init) {
        for (i = 0; i < MAXWATCH; i++) watch[i].fd = -1;
        watch_init = 1;
    }
    for (i = 0; i < MAXWATCH; i++)
        if (watch[i].fd < 0) {
            watch[i].fd = wfd; watch[i].want = want;
            watch[i].ready = ready; watch[i].u = u;
            return 0;
        }
    return -1;
}

void dnenv_unwatch(int wfd)
{
    int i;
    for (i = 0; watch_init && i < MAXWATCH; i++)
        if (watch[i].fd == wfd) watch[i].fd = -1;
}

void dnenv_pump(int timeout_ms)
{
    struct pollfd pfd[1 + MAXWATCH];
    int slot[1 + MAXWATCH];
    struct strbuf ctl, dat;
    static char cbuf[256];
    static unsigned char dbuf[1600];
    unsigned long t;
    int r, flags, i, n = 0;

    if (fd >= 0) {
        pfd[0].fd = fd;
        pfd[0].events = POLLIN;
        pfd[0].revents = 0;
        n = 1;
        for (i = 0; watch_init && i < MAXWATCH; i++)
            if (watch[i].fd >= 0 && (!watch[i].want || watch[i].want(watch[i].u))) {
                pfd[n].fd = watch[i].fd; pfd[n].events = POLLIN; pfd[n].revents = 0;
                slot[n] = i; n++;
            }
        r = poll(pfd, (unsigned long)n, timeout_ms > 100 ? 100 : timeout_ms);
        /* extra fds first; a callback may unwatch, so check the slot again */
        for (i = 1; r > 0 && i < n; i++)
            if ((pfd[i].revents & (POLLIN | POLLHUP | POLLERR)) &&
                watch[slot[i]].fd == pfd[i].fd)
                watch[slot[i]].ready(watch[slot[i]].u);
        if (r > 0 && (pfd[0].revents & POLLIN)) {
            for (;;) {
                ctl.maxlen = (int)sizeof cbuf; ctl.len = 0; ctl.buf = cbuf;
                dat.maxlen = (int)sizeof dbuf; dat.len = 0; dat.buf = (char *)dbuf;
                flags = 0;
                if (getmsg(fd, &ctl, &dat, &flags) < 0)
                    break;                              /* EAGAIN: queue drained */
                if (ctl.len >= (int)sizeof(ulong) &&
                    ((ulong *)cbuf)[0] == DL_UNITDATA_IND) {
                    dl_unitdata_ind_t *ind = (dl_unitdata_ind_t *)cbuf;
                    unsigned char *d = (unsigned char *)cbuf + ind->dl_dest_addr_offset;
                    unsigned char *s = (unsigned char *)cbuf + ind->dl_src_addr_offset;
                    if (dat.len > 0)
                        deliver(s, d, dbuf, (unsigned)dat.len);
                }
                /* other primitives (DL_UDERROR_IND, ...) ignored */
            }
        } else if (r < 0 && errno != EINTR) {
            perror("poll");
            stop = 1;
        }
    }
    t = now_ms();
    if (t - last_tick >= 100) {
        dn_tick((unsigned)(t - last_tick));
        last_tick = t;
    }
}

void dnenv_close(void)
{
    dn_shutdown();
    if (fd >= 0)
        close(fd);
    fd = -1;
}

/* ---- blocking logical links (portable, unchanged from the Linux backend) --- */

struct msg {
    struct msg *next;
    long len;
    unsigned char data[1];
};

struct dns {
    struct dn_link *link;
    int state;                  /* 0 connecting, 1 up, 2 gone */
    int reason;
    struct msg *head, *tail;
};

static void cb_connected(struct dn_link *l, const dn_u8 *data, unsigned len)
{
    struct dns *s = dn_get_user(l);
    (void)data; (void)len;
    if (s) s->state = 1;
}

static void cb_data(struct dn_link *l, const dn_u8 *buf, unsigned len)
{
    struct dns *s = dn_get_user(l);
    struct msg *m;
    if (!s) return;
    m = malloc(sizeof *m + len);
    if (!m) return;
    m->next = NULL;
    m->len = len;
    memcpy(m->data, buf, len);
    if (s->tail) s->tail->next = m; else s->head = m;
    s->tail = m;
}

static void cb_disconnect(struct dn_link *l, dn_u16 reason)
{
    struct dns *s = dn_get_user(l);
    if (s) { s->state = 2; s->reason = reason; s->link = NULL; }
}

static struct dn_object handler = {
    0, NULL, NULL, cb_data, cb_disconnect, NULL, cb_connected
};

struct dns *dns_connect(const struct dn_connreq *req, int timeout_ms, int *reason)
{
    struct dns *s = calloc(1, sizeof *s);
    unsigned long until = now_ms() + timeout_ms;
    if (!s) return NULL;
    s->link = dn_connect(req, &handler);
    if (!s->link) { free(s); if (reason) *reason = DN_R_RESOURCES; return NULL; }
    dn_set_user(s->link, s);
    while (s->state == 0 && now_ms() < until && !stop)
        dnenv_pump(100);
    if (s->state != 1) {
        if (reason) *reason = s->state == 2 ? s->reason : DN_R_UNREACHABLE;
        if (s->link) { dn_set_user(s->link, NULL); dn_disconnect(s->link, 0, NULL, 0); }
        free(s);
        return NULL;
    }
    return s;
}

static struct dns *accepted;
static int listening;
static struct dn_conninfo accepted_ci;

static void cb_connect(struct dn_link *l, const struct dn_conninfo *ci)
{
    struct dns *s;
    if (!listening || accepted || !(s = calloc(1, sizeof *s))) {
        dn_reject(l, DN_R_RESOURCES, NULL, 0);
        return;
    }
    s->link = l;
    s->state = 1;
    dn_set_user(l, s);
    accepted_ci = *ci;
    accepted = s;
    dn_accept(l, NULL, 0);
}

static struct dn_object listener = {
    0, NULL, cb_connect, cb_data, cb_disconnect, NULL, NULL
};

struct dns *dns_accept(dn_u8 objnum, int timeout_ms, struct dn_conninfo *ci)
{
    unsigned long until = now_ms() + timeout_ms;
    struct dns *s;
    if (!listener.number) {
        listener.number = objnum;
        if (dn_register_object(&listener)) return NULL;
    }
    listening = 1;
    while (!accepted && (timeout_ms < 0 || now_ms() < until) && !stop)
        dnenv_pump(100);
    listening = 0;
    s = accepted;
    accepted = NULL;
    if (s && ci) *ci = accepted_ci;
    return s;
}

long dns_read(struct dns *s, unsigned char *buf, long max, int timeout_ms)
{
    unsigned long until = now_ms() + timeout_ms;
    struct msg *m;
    long n;
    while (!s->head && s->state == 1 && now_ms() < until && !stop)
        dnenv_pump(100);
    m = s->head;
    if (!m) return s->state == 1 ? 0 : -1;
    s->head = m->next;
    if (!s->head) s->tail = NULL;
    n = m->len > max ? max : m->len;
    memcpy(buf, m->data, n);
    free(m);
    return n;
}

int dns_write(struct dns *s, const unsigned char *buf, long n)
{
    if (s->state != 1 || !s->link) return -1;
    if (dn_send(s->link, buf, (unsigned)n) < 0) return -1;
    dnenv_pump(0);
    return 0;
}

void dns_close(struct dns *s)
{
    unsigned long until = now_ms() + 5000;
    struct msg *m, *n;
    if (s->link && s->state == 1) {
        dn_disconnect(s->link, 0, NULL, 0);
        while (s->state == 1 && now_ms() < until)
            dnenv_pump(100);
    }
    if (s->link) dn_set_user(s->link, NULL);
    for (m = s->head; m; m = n) { n = m->next; free(m); }
    free(s);
}

int dns_reason(struct dns *s)
{
    return s->reason;
}

/* ---- (SINIX) extra DLPI streams: other ethertypes such as MOP ----------- */

static void extra_ready(void *u)
{
    struct extra *x = (struct extra *)u;
    struct strbuf ctl, dat;
    static char cbuf[256];
    static unsigned char dbuf[1600];
    int flags;

    for (;;) {
        ctl.maxlen = (int)sizeof cbuf; ctl.len = 0; ctl.buf = cbuf;
        dat.maxlen = (int)sizeof dbuf; dat.len = 0; dat.buf = (char *)dbuf;
        flags = 0;
        if (getmsg(x->fd, &ctl, &dat, &flags) < 0)
            break;
        if (ctl.len >= (int)sizeof(ulong) && ((ulong *)cbuf)[0] == DL_UNITDATA_IND && dat.len > 0) {
            dl_unitdata_ind_t *ind = (dl_unitdata_ind_t *)cbuf;
            unsigned char *d = (unsigned char *)cbuf + ind->dl_dest_addr_offset;
            unsigned char *s = (unsigned char *)cbuf + ind->dl_src_addr_offset;
            if (!memcmp(s, mymac, 6))
                continue;                               /* our own transmit */
            if (!have_decnet_mac && memcmp(d, mymac, 6) && !(d[0] & 1))
                continue;
            cnt.rx_frames++;
            cnt.rx_bytes += (unsigned long)dat.len;
            if (d[0] & 1) { cnt.mc_frames++; cnt.mc_bytes += (unsigned long)dat.len; }
            x->input(s, d, dbuf, (unsigned)dat.len);
        }
    }
}

int dnenv_bind_extra(unsigned type, const unsigned char *mcast,
                     void (*input)(const unsigned char *src, const unsigned char *dst,
                                   const unsigned char *payload, unsigned len))
{
    int nfd, save, fl, ok = 0;
    ulong style = 0;

    if (!g_path[0] || nxs >= MAXEXTRA)
        return -1;
    if ((nfd = open(g_path, O_RDWR)) < 0) { perror(g_path); return -1; }
    save = fd;                                          /* dl_* work on fd */
    fd = nfd;
    if (dl_info(&style) == 0 && (style != DL_STYLE2 || dl_attach(0) == 0) &&
        dl_bind((ulong)type) == 0) {
        ok = 1;
        if (mcast) dl_enabmulti(mcast);
    }
    fd = save;
    if (!ok) { close(nfd); return -1; }
    fl = fcntl(nfd, F_GETFL, 0);
    if (fl >= 0) fcntl(nfd, F_SETFL, fl | O_NONBLOCK);
    xs[nxs].fd = nfd;
    xs[nxs].type = type;
    xs[nxs].input = input;
    if (dnenv_watch(nfd, (int (*)(void *))0, extra_ready, &xs[nxs]) < 0) { close(nfd); return -1; }
    nxs++;
    return 0;
}

void dnenv_get_counters(struct dnenv_counters *c)
{
    *c = cnt;
}

void dnenv_get_circuit_counters(struct dnenv_counters *c)
{
    *c = ccnt;
}
