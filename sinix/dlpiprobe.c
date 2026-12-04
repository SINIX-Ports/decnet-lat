/* dlpiprobe.c - DLPI-Faehigkeits-Probe fuer DECnet-on-SINIX (Interface wd0).
 *
 * Default-Lauf (ARGUMENTLOS): nur ungefaehrlich/additiv:
 *   open /dev/wd, DL_ATTACH ppa 0, DL_INFO, aktuelle MAC lesen,
 *   DL_BIND sap 0x6003 (DECnet), DL_ENABMULTI AB:00:00:03:00:00.
 * Mit Argument "setmac": zusaetzlich DL_SET_PHYS_ADDR auf die DECnet-MAC
 *   testen UND die Original-MAC sofort wieder zuruecksetzen; "ubset" dasselbe
 *   vor dem BIND (so macht es dnhost).
 *   (Aendert kurz die MAC der ganzen Karte -> nur bewusst ausfuehren!)
 * "addr=area.node" waehlt die DECnet-Adresse dafuer (Default 1.1) - keine
 *   nehmen, die im Netz schon benutzt wird. Anderes Argument = Geraetepfad.
 *
 * C89, baut mit nativem SINIX-cc oder gcc. Nur /dev/wd (crw-rw-rw-), kein root
 * noetig zum Oeffnen; SET_PHYS/ENABMULTI koennen Privileg verlangen (-> EPERM).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stropts.h>
#include <sys/types.h>
#include <sys/dlpi.h>
#include "dlprim.h"

#define DEV "/dev/dlpi/wd0"
#define PPA 0
#define DECNET_SAP 0x6003

static int fd;
static char ctlbuf[2048];

static int getack(void)
{
    struct strbuf ctl;
    int flags = 0;
    int r;
    ctl.maxlen = (int)sizeof ctlbuf;
    ctl.len = 0;
    ctl.buf = ctlbuf;
    r = getmsg(fd, &ctl, (struct strbuf *)0, &flags);
    if (r < 0) { perror("getmsg"); return -1; }
    if (ctl.len < DL_PRIMLEN) { fprintf(stderr, "short ack (%d)\n", ctl.len); return -1; }
    return ctl.len;
}

static int putreq2(void *buf, int len, int hi)
{
    struct strbuf ctl;
    ctl.maxlen = 0;
    ctl.len = len;
    ctl.buf = (char *)buf;
    if (putmsg(fd, &ctl, (struct strbuf *)0, hi ? RS_HIPRI : 0) < 0) { perror("putmsg"); return -1; }
    return 0;
}
static int putreq(void *buf, int len) { return putreq2(buf, len, 0); }

static ulong prim_of(void) { return DL_PRIM(ctlbuf); }

static void show_err(const char *what)
{
    ulong p = prim_of();
    if (p == DL_ERROR_ACK) {
        dl_error_ack_t *e = (dl_error_ack_t *)ctlbuf;
        printf("  %s -> DL_ERROR_ACK err_prim=0x%lx dl_errno=%lu unix_errno=%lu (%s)\n",
               what, (unsigned long)e->dl_error_primitive, (unsigned long)e->dl_errno,
               (unsigned long)e->dl_unix_errno, strerror((int)e->dl_unix_errno));
    } else {
        printf("  %s -> unexpected primitive 0x%lx\n", what, (unsigned long)p);
    }
}

static void prmac(const unsigned char *m, int n)
{
    int i;
    for (i = 0; i < n; i++) printf("%02x%s", m[i], (i + 1 < n) ? ":" : "");
}

static int phys_curr(unsigned char *out, int *outlen)
{
    dl_phys_addr_req_t p;
    dl_phys_addr_ack_t *pa;
    p.dl_primitive = DL_PHYS_ADDR_REQ;
    p.dl_addr_type = DL_CURR_PHYS_ADDR;
    if (putreq(&p, sizeof p) < 0) return -1;
    if (getack() < 0) return -1;
    if (prim_of() != DL_PHYS_ADDR_ACK) { show_err("PHYS_ADDR"); return -1; }
    pa = (dl_phys_addr_ack_t *)ctlbuf;
    if (out) { memcpy(out, ctlbuf + pa->dl_addr_offset, pa->dl_addr_length); }
    if (outlen) *outlen = (int)pa->dl_addr_length;
    return 0;
}

static int set_phys(const unsigned char *mac, int len)
{
    char buf[sizeof(dl_set_phys_addr_req_t) + 16];
    dl_set_phys_addr_req_t *s = (dl_set_phys_addr_req_t *)buf;
    s->dl_primitive = DL_SET_PHYS_ADDR_REQ;
    s->dl_addr_length = (ulong)len;
    s->dl_addr_offset = (ulong)sizeof(dl_set_phys_addr_req_t);
    memcpy(buf + sizeof(dl_set_phys_addr_req_t), mac, len);
    if (putreq(buf, (int)(sizeof(dl_set_phys_addr_req_t) + len)) < 0) return -1;
    if (getack() < 0) return -1;
    return (prim_of() == DL_OK_ACK) ? 0 : -1;
}

/* put the original MAC back; keeps trying, the whole host depends on it */
static void restore_mac(const unsigned char *mac, int len)
{
    unsigned char now[16];
    int i, nl = 0;
    for (i = 0; i < 5; i++) {
        if (len > 0 && set_phys(mac, len) == 0 && phys_curr(now, &nl) == 0 &&
            nl == len && memcmp(now, mac, len) == 0) {
            printf("    restored original MAC: "); prmac(now, nl); printf("\n");
            return;
        }
        show_err("RESTORE set_phys");
        sleep(1);
    }
    printf("!!! ORIGINAL MAC NOT RESTORED: "); prmac(mac, len);
    printf(" - reboot to get it back\n");
}

int main(int argc, char **argv)
{
    static unsigned char dnmac[6] = {0xAA,0x00,0x04,0x00,0x01,0x04}; /* 1.1, or addr= */
    const char *dev = DEV;
    int dosetmac = 0, dotx = 0, dosetub = 0, i;
    unsigned char origmac[16];
    int origlen = 0;
    ulong style = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "setmac") == 0) dosetmac = 1;
        else if (strcmp(argv[i], "tx") == 0) dotx = 1;
        else if (strcmp(argv[i], "ubset") == 0) dosetub = 1;
        else if (strncmp(argv[i], "addr=", 5) == 0) {
            int area, node;
            if (sscanf(argv[i] + 5, "%d.%d", &area, &node) != 2 || area < 1 || area > 63 ||
                node < 1 || node > 1023) { fprintf(stderr, "bad %s\n", argv[i]); return 2; }
            dnmac[4] = (unsigned char)(node & 0xff);
            dnmac[5] = (unsigned char)((area << 2) | (node >> 8));
        }
        else dev = argv[i];
    }

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }
    printf("opened %s\n", dev);

    /* INFO first (learn provider style) */
    {
        dl_info_req_t q;
        dl_info_ack_t *ia;
        q.dl_primitive = DL_INFO_REQ;
        if (putreq2(&q, sizeof q, 1) < 0) return 1;   /* INFO_REQ = M_PCPROTO */
        if (getack() < 0) return 1;
        if (prim_of() != DL_INFO_ACK) { show_err("INFO (continuing anyway)"); }
        else {
            ia = (dl_info_ack_t *)ctlbuf;
            style = ia->dl_provider_style;
            printf("INFO: mac_type=%lu style=0x%lx max_sdu=%lu min_sdu=%lu addr_len=%lu sap_len=%ld ver=%lu\n",
                   (unsigned long)ia->dl_mac_type, (unsigned long)ia->dl_provider_style,
                   (unsigned long)ia->dl_max_sdu, (unsigned long)ia->dl_min_sdu,
                   (unsigned long)ia->dl_addr_length, (long)ia->dl_sap_length,
                   (unsigned long)ia->dl_version);
        }
    }

    /* ATTACH ppa 0 only for STYLE2 providers */
    if (style == DL_STYLE2) {
        dl_attach_req_t a;
        a.dl_primitive = DL_ATTACH_REQ;
        a.dl_ppa = PPA;
        if (putreq(&a, sizeof a) < 0) return 1;
        if (getack() < 0) return 1;
        if (prim_of() != DL_OK_ACK) { show_err("ATTACH"); }
        else printf("ATTACH ppa %d -> OK\n", PPA);
    } else {
        printf("STYLE1 (ppa implicit via node) - ATTACH uebersprungen\n");
    }

    /* current MAC (factory/burned-in) */
    if (phys_curr(origmac, &origlen) == 0) {
        printf("current MAC: ");
        prmac(origmac, origlen);
        printf("  (len %d)\n", origlen);
    }

    /* UNBOUND set_phys test (before any BIND): isolates "bound state" from
       "other streams/IP" as the DL_BUSY cause. */
    if (dosetub) {
        printf("--- UNBOUND SET_PHYS_ADDR (vor BIND) ---\n");
        if (set_phys(dnmac, 6) == 0) {
            unsigned char now[16]; int nl = 0;
            printf("*** SET_PHYS_ADDR (unbound) "); prmac(dnmac, 6); printf(" -> OK!\n");
            if (phys_curr(now, &nl) == 0) { printf("    read back: "); prmac(now, nl); printf("\n"); }
            restore_mac(origmac, origlen);
        } else {
            show_err("*** SET_PHYS_ADDR (unbound)");
        }
        printf("done.\n");
        close(fd);
        return 0;
    }

    /* BIND sap 0x6003 (harmless: separate stream/SAP from IP) */
    {
        dl_bind_req_t b;
        dl_bind_ack_t *ba;
        memset(&b, 0, sizeof b);
        b.dl_primitive = DL_BIND_REQ;
        b.dl_sap = DECNET_SAP;
        b.dl_service_mode = DL_CLDLS;
        if (putreq(&b, sizeof b) < 0) return 1;
        if (getack() < 0) return 1;
        if (prim_of() == DL_BIND_ACK) {
            ba = (dl_bind_ack_t *)ctlbuf;
            printf("BIND sap 0x%x -> OK (bound dlsap len %lu)\n",
                   DECNET_SAP, (unsigned long)ba->dl_addr_length);
        } else show_err("BIND 0x6003");
    }

    /* ENABMULTI AB:00:00:03:00:00 (DECnet all-endnodes; additive filter) */
    {
        char buf[sizeof(dl_enabmulti_req_t) + 16];
        dl_enabmulti_req_t *m = (dl_enabmulti_req_t *)buf;
        static unsigned char mc[6] = {0xAB,0x00,0x00,0x03,0x00,0x00};
        m->dl_primitive = DL_ENABMULTI_REQ;
        m->dl_addr_length = 6;
        m->dl_addr_offset = (ulong)sizeof(dl_enabmulti_req_t);
        memcpy(buf + sizeof(dl_enabmulti_req_t), mc, 6);
        if (putreq(buf, (int)(sizeof(dl_enabmulti_req_t) + 6)) < 0) return 1;
        if (getack() < 0) return 1;
        if (prim_of() == DL_OK_ACK) printf("ENABMULTI AB:00:00:03:00:00 -> OK\n");
        else show_err("ENABMULTI");
    }

    /* TX (only with 'tx'): send one 0x6003 frame to DECnet all-endnodes multicast */
    if (dotx) {
        char cbuf[sizeof(dl_unitdata_req_t) + 16];
        dl_unitdata_req_t *u = (dl_unitdata_req_t *)cbuf;
        unsigned char *da = (unsigned char *)(cbuf + sizeof(dl_unitdata_req_t));
        struct strbuf ctl, dat;
        static unsigned char payload[46];
        int k, rep;
        memset(cbuf, 0, sizeof cbuf);
        u->dl_primitive = DL_UNITDATA_REQ;
        u->dl_dest_addr_length = 8;                        /* 6 MAC + 2 SAP */
        u->dl_dest_addr_offset = (ulong)sizeof(dl_unitdata_req_t);
        da[0]=0xAB; da[1]=0x00; da[2]=0x00; da[3]=0x03; da[4]=0x00; da[5]=0x00; /* all-endnodes */
        da[6]=0x60; da[7]=0x03;                            /* SAP/ethertype 0x6003 */
        for (k = 0; k < (int)sizeof payload; k++) payload[k] = (unsigned char)k;
        payload[0] = 0x2d;                                 /* marker */
        ctl.maxlen = 0; ctl.len = (int)(sizeof(dl_unitdata_req_t) + 8); ctl.buf = cbuf;
        dat.maxlen = 0; dat.len = (int)sizeof payload; dat.buf = (char *)payload;
        for (rep = 0; rep < 3; rep++) {
            if (putmsg(fd, &ctl, &dat, 0) < 0) { perror("putmsg UNITDATA"); break; }
            printf("TX #%d: %d bytes -> AB:00:00:03:00:00 type 0x6003\n", rep + 1, (int)sizeof payload);
            sleep(1);
        }
    }

    /* THE CRUX (only with 'setmac'): set DECnet MAC, confirm, restore */
    if (dosetmac) {
        printf("--- setmac: testing DL_SET_PHYS_ADDR (will restore) ---\n");
        if (set_phys(dnmac, 6) == 0) {
            unsigned char now[16]; int nl = 0;
            printf("*** SET_PHYS_ADDR "); prmac(dnmac, 6); printf(" -> OK (DECnet MAC settable!)\n");
            if (phys_curr(now, &nl) == 0) { printf("    read back: "); prmac(now, nl); printf("\n"); }
            restore_mac(origmac, origlen);
        } else {
            show_err("*** SET_PHYS_ADDR");
            printf("    (DL_NOTSUPPORTED -> Treiber kann MAC nicht setzen; EPERM -> nur Privileg noetig)\n");
        }
    } else {
        printf("(set_phys test skipped - run with argument 'setmac' to test, deliberately)\n");
    }

    printf("done.\n");
    close(fd);
    return 0;
}
