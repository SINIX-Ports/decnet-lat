/*
 * latgw.c - LAT-to-Telnet gateway for SINIX / Reliant UNIX.
 *
 * Offers a LAT service (ethertype 0x6004 via DLPI) on the interface. When a
 * LAT terminal server / VMS SET HOST/LAT opens a session to it, the gateway
 * makes a TCP/telnet connection to a target (default 127.0.0.1:23, i.e. the
 * local SINIX login) and shuttles the LAT session <-> telnet, so no local
 * pty/login handling is needed - telnetd does that. Does client-side telnet
 * option negotiation and reports a terminal type (default vt100) to telnetd.
 *
 * Usage: latgw [-i iface] [-s service] [-t host:port] [-T termtype] [-v]
 *        (root; defaults: -i wd0 -s SINIX -t 127.0.0.1:23 -T vt100)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/dlpi.h>
#include "dlprim.h"
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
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

#define DLPI_DIR    "/dev/dlpi/"
#define MAXS        64          /* max LAT sessions we track */
#define OBUF        8192        /* per-session pending telnet->LAT bytes */
#define OBUF_HI     4096        /* above this: stop reading telnet (backpressure) */
#define DEF_CHUNK   80          /* feed LAT in small slots (kleinere Pakete) */
#define DEF_GAP     8           /* ms between slots (5-10ms, far-end schonen) */

/* telnet protocol */
#define T_SE 240
#define T_SB 250
#define T_WILL 251
#define T_WONT 252
#define T_DO 253
#define T_DONT 254
#define T_IAC 255
#define O_ECHO 1
#define O_SGA 3
#define O_TTYPE 24

static int fd = -1;                 /* DLPI stream */
static unsigned char mymac[6];
static volatile sig_atomic_t stop;
static char dlbuf[2048];
static unsigned long last_tick;
static FILE *logf;

static const char *g_term = "vt100";
static struct sockaddr_in g_target;
static unsigned g_chunk = DEF_CHUNK;        /* LAT slot feed size */
static unsigned long g_gap = DEF_GAP;       /* ms between slots */

struct sess {
    int used;
    int sock;
    int st;                         /* telnet parse state */
    unsigned char sbopt;
    unsigned char ob[OBUF];         /* pending clean data -> LAT */
    unsigned oblen;
    unsigned long next_out;         /* earliest ms for the next slot (pacing) */
    time_t t0;                      /* session start, for the close log line */
    char node[17], port[17];        /* LAT peer, for the close log line */
};
static struct sess S[MAXS];

/* ---------------- DLPI helpers (as in latcli) ---------------- */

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

/* ---------------- telnet client side ---------------- */

static void tn_cmd(int sock, int cmd, int opt)
{
    unsigned char b[3];
    b[0] = T_IAC; b[1] = (unsigned char)cmd; b[2] = (unsigned char)opt;
    write(sock, b, 3);
}

static void tn_ttype(int sock)
{
    unsigned char b[64];
    int k = 0;
    size_t tl = strlen(g_term);
    b[k++] = T_IAC; b[k++] = T_SB; b[k++] = O_TTYPE; b[k++] = 0;  /* IS */
    if (tl > 40) tl = 40;
    memcpy(b + k, g_term, tl); k += (int)tl;
    b[k++] = T_IAC; b[k++] = T_SE;
    write(sock, b, (size_t)k);
}

/* queue clean terminal data for a LAT session (drained paced by drain_out) */
static void queue_out(struct sess *p, const unsigned char *d, int len)
{
    int i;
    for (i = 0; i < len; i++) {
        if (p->oblen >= OBUF) break;    /* backpressure should prevent this */
        p->ob[p->oblen++] = d[i];
    }
}

/* Feed ONE small slot into LAT, but only after the previous slot has drained
   and the pacing gap elapsed: smaller packets + 5-10ms gap, so a slow LAT
   client (e.g. the retrostar web login) does not drop characters. Honours
   lat_write()'s return so nothing is ever silently discarded. */
static void drain_out(int sid)
{
    struct sess *p = &S[sid];
    unsigned room, w;
    int r;

    if (p->oblen == 0) return;
    if (lat_room(sid) < LAT_TXBUF) return;      /* previous slot not drained */
    if (now_ms() < p->next_out) return;         /* pacing gap not elapsed */
    w = p->oblen;
    if (w > g_chunk) w = g_chunk;
    room = lat_room(sid);
    if (w > room) w = room;
    r = lat_write(sid, p->ob, w);
    if (r <= 0) return;
    if ((unsigned)r < p->oblen) memmove(p->ob, p->ob + r, p->oblen - (unsigned)r);
    p->oblen -= (unsigned)r;
    p->next_out = now_ms() + g_gap;
}

/* process telnet bytes from the server: negotiate, strip IAC, queue the clean
   terminal data for the LAT session (drained small+paced by drain_out). */
static void tn_from_server(int sid, unsigned char *in, int n)
{
    struct sess *p = &S[sid];
    unsigned char clean[2048];
    int ci = 0, i;

    for (i = 0; i < n; i++) {
        unsigned char b = in[i];
        switch (p->st) {
        case 0:
            if (b == T_IAC) p->st = 1;
            else clean[ci++] = b;
            break;
        case 1:
            if (b == T_IAC) { clean[ci++] = T_IAC; p->st = 0; }
            else if (b == T_WILL) p->st = 2;
            else if (b == T_WONT) p->st = 3;
            else if (b == T_DO) p->st = 4;
            else if (b == T_DONT) p->st = 5;
            else if (b == T_SB) p->st = 6;
            else p->st = 0;             /* ignore 2-byte cmds (GA/NOP/...) */
            break;
        case 2:                         /* server WILL opt */
            if (b == O_ECHO || b == O_SGA) tn_cmd(p->sock, T_DO, b);
            else tn_cmd(p->sock, T_DONT, b);
            p->st = 0; break;
        case 3:                         /* server WONT opt */
            tn_cmd(p->sock, T_DONT, b); p->st = 0; break;
        case 4:                         /* server DO opt */
            if (b == O_TTYPE || b == O_SGA) tn_cmd(p->sock, T_WILL, b);
            else tn_cmd(p->sock, T_WONT, b);
            p->st = 0; break;
        case 5:                         /* server DONT opt */
            tn_cmd(p->sock, T_WONT, b); p->st = 0; break;
        case 6:                         /* SB: remember option, wait IAC SE */
            p->sbopt = b; p->st = 7; break;
        case 7:
            if (b == T_SE) {
                if (p->sbopt == O_TTYPE)    /* server asked SEND -> reply IS term */
                    tn_ttype(p->sock);
                p->st = 0;
            } else if (b == T_IAC) {
                p->st = 7;              /* stay; (skip embedded SB data) */
            }
            /* else: SB payload byte, swallow (we only care about TTYPE SEND) */
            break;
        default: p->st = 0; break;
        }
        if (ci >= (int)sizeof clean - 2) { queue_out(p, clean, ci); ci = 0; }
    }
    if (ci > 0) queue_out(p, clean, ci);
    drain_out(sid);
}

static int tcp_connect(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    if (connect(s, (struct sockaddr *)&g_target, sizeof g_target) < 0) {
        close(s);
        return -1;
    }
    return s;
}

/* ---------------- lat_env callbacks ---------------- */

static void l_send(void *ctx, const unsigned char *dst, const unsigned char *payload, unsigned len)
{
    (void)ctx;
    send_eth(LAT_ETHERTYPE, dst, payload, len);
}

/* keystrokes from the LAT client -> telnet server (escape IAC) */
static void l_data(void *ctx, int sid, const unsigned char *buf, unsigned len)
{
    unsigned char out[2048];
    unsigned i, o = 0;
    (void)ctx;
    if (sid < 0 || sid >= MAXS || S[sid].sock < 0) return;
    for (i = 0; i < len; i++) {
        if (o >= sizeof out - 2) { write(S[sid].sock, out, o); o = 0; }
        out[o++] = buf[i];
        if (buf[i] == T_IAC) out[o++] = T_IAC;   /* double IAC */
    }
    if (o) write(S[sid].sock, out, o);
}

static void copyname(char *dst, const char *src)
{
    int i = 0;
    if (src) while (src[i] && i < 16) { dst[i] = src[i]; i++; }
    dst[i] = 0;
    if (!i) strcpy(dst, "?");
}

/* end a session: one log line with peer, why and duration, then free it.
   Callers clear the slot BEFORE anything that may fire LAT_EV_DOWN again
   (lat_disconnect, lat_shutdown), so every close is logged exactly once. */
static void sess_closed(int sid, const char *why, int reason)
{
    long dur = (long)(time((time_t *)0) - S[sid].t0);
    if (reason >= 0)
        fprintf(stderr, "session %d from %s/%s closed: %s (reason %d) after %lds\n",
                sid, S[sid].node, S[sid].port, why, reason, dur);
    else
        fprintf(stderr, "session %d from %s/%s closed: %s after %lds\n",
                sid, S[sid].node, S[sid].port, why, dur);
    if (S[sid].sock >= 0) close(S[sid].sock);
    S[sid].sock = -1; S[sid].used = 0; S[sid].st = 0; S[sid].oblen = 0;
}

static void l_event(void *ctx, int sid, int ev, int reason)
{
    (void)ctx;
    if (sid < 0 || sid >= MAXS) return;
    if (ev == LAT_EV_DOWN && S[sid].used)
        sess_closed(sid, "LAT side disconnected", reason);
}

static void l_incoming(void *ctx, int sid, const char *node, const char *port)
{
    int s;
    (void)ctx;
    if (sid < 0 || sid >= MAXS) { lat_answer(sid, 5); return; }
    s = tcp_connect();
    if (s < 0) {
        fprintf(stderr, "session %d from %s/%s: target connect failed\n", sid, node ? node : "?", port ? port : "?");
        lat_answer(sid, 5);             /* 5 = resources */
        return;
    }
    S[sid].used = 1; S[sid].sock = s; S[sid].st = 0;
    S[sid].oblen = 0; S[sid].next_out = 0;
    S[sid].t0 = time((time_t *)0);
    copyname(S[sid].node, node);
    copyname(S[sid].port, port);
    fprintf(stderr, "session %d from %s/%s -> telnet fd %d\n", sid, node ? node : "?", port ? port : "?", s);
    lat_answer(sid, 0);                 /* accept */
}

static void l_log(void *ctx, const char *msg)
{
    (void)ctx;
    if (logf) { fprintf(logf, "%s\n", msg); fflush(logf); }
}

static void on_signal(int sig) { (void)sig; stop = 1; }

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

int main(int argc, char **argv)
{
    static unsigned char lat_mcast[6] = {0x09,0x00,0x2b,0x00,0x00,0x0f};
    struct lat_env e;
    const char *iface = "wd0", *service = "SINIX", *target = "127.0.0.1:23", *nodename = "SINIX";
    const char *ident = "SINIX LAT->telnet gateway";
    char path[64], host[128];
    char *colon;
    ulong style = 0;
    int verbose = 0, fl, i, port = 23;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-i") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) service = argv[++i];
        else if (!strcmp(argv[i], "-t") && i + 1 < argc) target = argv[++i];
        else if (!strcmp(argv[i], "-T") && i + 1 < argc) g_term = argv[++i];
        else if (!strcmp(argv[i], "-N") && i + 1 < argc) nodename = argv[++i];
        else if (!strcmp(argv[i], "-c") && i + 1 < argc) g_chunk = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-g") && i + 1 < argc) g_gap = (unsigned long)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-I") && i + 1 < argc) ident = argv[++i];
        else {
            fprintf(stderr, "usage: %s [-i iface] [-s service] [-t host:port] [-T term] [-N node] [-I ident] [-c chunk] [-g gapms] [-v]\n", argv[0]);
            return 2;
        }
    }
    if (g_chunk < 1) g_chunk = 1;
    if (g_chunk > LAT_TXBUF) g_chunk = LAT_TXBUF;

    strncpy(host, target, sizeof host - 1);
    host[sizeof host - 1] = 0;
    colon = strchr(host, ':');
    if (colon) { *colon = 0; port = atoi(colon + 1); }
    memset(&g_target, 0, sizeof g_target);
    g_target.sin_family = AF_INET;
    g_target.sin_port = htons((unsigned short)port);
    g_target.sin_addr.s_addr = inet_addr(host);
    if (g_target.sin_addr.s_addr == (unsigned long)-1) {
        struct hostent *he = gethostbyname(host);
        if (!he) { fprintf(stderr, "bad target host %s\n", host); return 1; }
        memcpy(&g_target.sin_addr, he->h_addr, (size_t)he->h_length);
    }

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

    for (i = 0; i < MAXS; i++) { S[i].used = 0; S[i].sock = -1; S[i].st = 0; }
    if (verbose) logf = fopen("/tmp/latgw.log", "w");

    memset(&e, 0, sizeof e);
    e.send_frame = l_send;
    e.data = l_data;
    e.event = l_event;
    e.incoming = l_incoming;
    e.log = l_log;
    e.verbose = verbose;
    memcpy(e.mac, mymac, 6);
    sanitize_node(e.node, nodename);
    strcpy(e.ident, "SINIX LAT-Telnet gateway");
    lat_init(&e, (unsigned)(time((time_t *)0) ^ (getpid() << 4)));
    lat_offer(service, ident);         /* lat_offer truncates to the LAT limit */

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    last_tick = now_ms();

    fprintf(stderr, "latgw: offering LAT service '%s' as node '%s' on %s, target %s, term %s (chunk %u, gap %lums)\n",
            service, e.node, iface, target, g_term, g_chunk, g_gap);

    while (!stop) {
        struct pollfd pf[1 + MAXS];
        int map[1 + MAXS];
        int nf = 0, r, tmo, pending = 0;
        unsigned long t;

        pf[nf].fd = fd; pf[nf].events = POLLIN; pf[nf].revents = 0; map[nf] = -1; nf++;
        for (i = 0; i < MAXS; i++) {
            if (S[i].used && S[i].sock >= 0 && S[i].oblen < OBUF_HI) {
                pf[nf].fd = S[i].sock; pf[nf].events = POLLIN; pf[nf].revents = 0;
                map[nf] = i; nf++;
            }
            if (S[i].used && S[i].oblen > 0) pending = 1;
        }
        tmo = pending ? (g_gap ? (int)g_gap : 1) : 100;
        r = poll(pf, nf, tmo);
        if (r > 0) {
            if (pf[0].revents & POLLIN) drain_dlpi();
            for (i = 1; i < nf; i++) {
                if (pf[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                    unsigned char buf[2048];
                    int sid = map[i];
                    int nn = (int)read(S[sid].sock, buf, sizeof buf);
                    if (nn <= 0) {
                        sess_closed(sid, nn == 0 ? "telnet side ended (logout)"
                                                 : "telnet read error", -1);
                        lat_disconnect(sid);
                    } else {
                        tn_from_server(sid, buf, nn);
                    }
                }
            }
        }
        for (i = 0; i < MAXS; i++)
            if (S[i].used && S[i].sock >= 0 && S[i].oblen > 0) drain_out(i);
        t = now_ms();
        if (t - last_tick >= 100) { lat_tick((unsigned)(t - last_tick)); last_tick = t; }
    }

    for (i = 0; i < MAXS; i++) if (S[i].used) sess_closed(i, "gateway shutdown", -1);
    lat_shutdown();
    if (fd >= 0) close(fd);
    fprintf(stderr, "latgw: stopped\n");
    return 0;
}
