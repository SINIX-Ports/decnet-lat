/*
 * mcprobe - DLPI-Empfangsdiagnose fuer LAT-Multicasts (09:00:2B:00:00:0F)
 *
 * Aufruf: mcprobe multi|phys|promisc [sekunden] [iface]   (Default 30 s, wd0)
 *
 *   multi   eigener Stream an SAP 0x6004 + DL_ENABMULTI auf die LAT-Adresse,
 *           also genau der Weg von latcli/latgwd/latcached. Geht als normaler
 *           User. DER aussagekraeftige Test: listet jeden Absender. Auch die
 *           eigenen Announcements (latgwd) muessen erscheinen - die reicht der
 *           wd-Treiber intern an andere Streams weiter. Fehlen selbst die, ist
 *           der Treiberzustand kaputt, nicht das Netz.
 *   phys    DL_PROMISC_PHYS (nur root). wd liefert dann rohe Ethernet-Frames
 *           ohne DLPI-Header. ACHTUNG: Frames, deren Ethertype ein anderer
 *           Stream gebunden hat (0x6003 dnhost, 0x6004 latgwd/latcached),
 *           gibt wd NUR an diese Streams - sie erscheinen hier nie. Taugt
 *           also nur fuer den uebrigen Verkehr (Typ-Statistik).
 *   promisc DL_PROMISC_MULTI - vom wd-Treiber nicht unterstuetzt
 *           (DL_UNSUPPORTED), der Vollstaendigkeit halber.
 *
 * Entstanden bei der Jagd nach einem Empfangsausfall auf der PCD-5T
 * (ENABMULTI meldete OK, es kam aber nichts an; Reboot behob es).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <stropts.h>
#include <sys/types.h>
#include <sys/dlpi.h>

static int fd;
static char cbuf[512];
static unsigned char dbuf[1600];
static unsigned char lat[6] = {0x09,0x00,0x2b,0x00,0x00,0x0f};

static int put(void *b, int len, int hi)
{
    struct strbuf c;
    c.maxlen = 0; c.len = len; c.buf = (char *)b;
    return putmsg(fd, &c, (struct strbuf *)0, hi ? RS_HIPRI : 0);
}
static ulong ack(void)
{
    struct strbuf c;
    int fl = 0;
    c.maxlen = sizeof cbuf; c.len = 0; c.buf = cbuf;
    if (getmsg(fd, &c, (struct strbuf *)0, &fl) < 0) return 0;
    return ((ulong *)cbuf)[0];
}
static void report(const char *what, ulong want)
{
    ulong p = ack();
    if (p == want) printf("%s: OK\n", what);
    else if (p == DL_ERROR_ACK)
        printf("%s: DL_ERROR_ACK dl_errno=%lu unix=%lu\n", what,
               (unsigned long)((dl_error_ack_t *)cbuf)->dl_errno,
               (unsigned long)((dl_error_ack_t *)cbuf)->dl_unix_errno);
    else printf("%s: unerwartet 0x%lx\n", what, (unsigned long)p);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "multi";
    int secs = argc > 2 ? atoi(argv[2]) : 30;
    char path[64];
    dl_info_req_t iq;
    dl_bind_req_t bq;
    time_t end;
    long hits = 0, other = 0, nmsg = 0, bad = 0, mcast = 0;
    unsigned types[32]; long tcnt[32]; int ntypes = 0, k2;
    unsigned char seen[32][6];
    int nseen = 0, i;

    sprintf(path, "/dev/dlpi/%s", argc > 3 ? argv[3] : "wd0");
    if ((fd = open(path, O_RDWR)) < 0) { perror(path); return 1; }

    iq.dl_primitive = DL_INFO_REQ;
    put(&iq, sizeof iq, 1); report("DL_INFO", DL_INFO_ACK);

    memset(&bq, 0, sizeof bq);
    bq.dl_primitive = DL_BIND_REQ; bq.dl_sap = 0x6004; bq.dl_service_mode = DL_CLDLS;
    put(&bq, sizeof bq, 0); report("DL_BIND 0x6004", DL_BIND_ACK);

    if (!strcmp(mode, "promisc")) {
        dl_promiscon_req_t pq;
        pq.dl_primitive = DL_PROMISCON_REQ; pq.dl_level = DL_PROMISC_MULTI;
        put(&pq, sizeof pq, 0); report("DL_PROMISCON MULTI", DL_OK_ACK);
    } else if (!strcmp(mode, "phys")) {
        /* volle Promiscuous-Stufe: Karte nimmt alles, Filter egal */
        dl_promiscon_req_t pq;
        pq.dl_primitive = DL_PROMISCON_REQ; pq.dl_level = DL_PROMISC_PHYS;
        put(&pq, sizeof pq, 0); report("DL_PROMISCON PHYS", DL_OK_ACK);
    } else {
        char b[sizeof(dl_enabmulti_req_t) + 8];
        dl_enabmulti_req_t *m = (dl_enabmulti_req_t *)b;
        m->dl_primitive = DL_ENABMULTI_REQ;
        m->dl_addr_length = 6;
        m->dl_addr_offset = sizeof(dl_enabmulti_req_t);
        memcpy(b + sizeof(dl_enabmulti_req_t), lat, 6);
        put(b, sizeof(dl_enabmulti_req_t) + 6, 0); report("DL_ENABMULTI 09:00:2b:00:00:0f", DL_OK_ACK);
    }

    end = time((time_t *)0) + secs;
    while (time((time_t *)0) < end) {
        struct pollfd pf;
        struct strbuf c, d;
        int fl = 0;
        pf.fd = fd; pf.events = POLLIN; pf.revents = 0;
        if (poll(&pf, 1, 500) <= 0) continue;
        c.maxlen = sizeof cbuf; c.len = 0; c.buf = cbuf;
        d.maxlen = sizeof dbuf; d.len = 0; d.buf = (char *)dbuf;
        if (getmsg(fd, &c, &d, &fl) < 0) continue;
        nmsg++;
        if (nmsg <= 5) {        /* die ersten Meldungen roh zeigen */
            printf("  msg %ld: ctl.len=%d dat.len=%d flags=%d", nmsg, c.len, d.len, fl);
            if (c.len >= (int)sizeof(ulong))
                printf(" prim=0x%lx", (unsigned long)((ulong *)cbuf)[0]);
            if (c.len >= (int)sizeof(dl_unitdata_ind_t)) {
                dl_unitdata_ind_t *x = (dl_unitdata_ind_t *)cbuf;
                printf(" dst(len %lu off %lu) src(len %lu off %lu)",
                       (unsigned long)x->dl_dest_addr_length, (unsigned long)x->dl_dest_addr_offset,
                       (unsigned long)x->dl_src_addr_length, (unsigned long)x->dl_src_addr_offset);
            }
            printf("\n");
        }
        if (c.len < 0 && d.len >= 14) {
            /* Promiscuous: wd liefert rohe Ethernet-Frames ohne DLPI-Header */
            unsigned char *dst = dbuf, *src = dbuf + 6;
            unsigned type = (dbuf[12] << 8) | dbuf[13];
            if (nmsg <= 8) {
                int k;
                printf("    roh:");
                for (k = 0; k < 16 && k < d.len; k++) printf(" %02x", dbuf[k]);
                printf("\n");
            }
            for (k2 = 0; k2 < ntypes; k2++) if (types[k2] == type) break;
            if (k2 == ntypes && ntypes < 32) { types[ntypes] = type; tcnt[ntypes] = 0; ntypes++; }
            if (k2 < 32) tcnt[k2]++;
            if (dst[0] & 1) mcast++;
            if (memcmp(dst, lat, 6) || type != 0x6004) { other++; continue; }
            hits++;
            for (i = 0; i < nseen; i++) if (!memcmp(seen[i], src, 6)) break;
            if (i == nseen && nseen < 32) {
                memcpy(seen[nseen++], src, 6);
                printf("  von %02x:%02x:%02x:%02x:%02x:%02x (roh)\n",
                       src[0], src[1], src[2], src[3], src[4], src[5]);
            }
            continue;
        }
        if (c.len >= (int)sizeof(dl_unitdata_ind_t) && ((ulong *)cbuf)[0] == DL_UNITDATA_IND) {
            dl_unitdata_ind_t *ind = (dl_unitdata_ind_t *)cbuf;
            unsigned char *dst, *src;
            if (ind->dl_dest_addr_length < 6 || ind->dl_src_addr_length < 6 ||
                ind->dl_dest_addr_offset + 6 > (ulong)c.len ||
                ind->dl_src_addr_offset + 6 > (ulong)c.len) { bad++; continue; }
            dst = (unsigned char *)cbuf + ind->dl_dest_addr_offset;
            src = (unsigned char *)cbuf + ind->dl_src_addr_offset;
            if (nmsg <= 5)
                printf("    dst %02x:%02x:%02x:%02x:%02x:%02x  src %02x:%02x:%02x:%02x:%02x:%02x\n",
                       dst[0], dst[1], dst[2], dst[3], dst[4], dst[5],
                       src[0], src[1], src[2], src[3], src[4], src[5]);
            if (memcmp(dst, lat, 6)) { other++; continue; }
            hits++;
            for (i = 0; i < nseen; i++) if (!memcmp(seen[i], src, 6)) break;
            if (i == nseen && nseen < 32) {
                memcpy(seen[nseen++], src, 6);
                printf("  von %02x:%02x:%02x:%02x:%02x:%02x\n",
                       src[0], src[1], src[2], src[3], src[4], src[5]);
            }
        }
    }
    printf("%s: %ld LAT-Multicasts von %d Absendern in %d s (Meldungen %ld, sonstige %ld, defekt %ld)\n",
           mode, hits, nseen, secs, nmsg, other, bad);
    if (ntypes) {
        printf("Rohframes mit Multicast-Bit im Ziel: %ld\nTyp/Laenge-Feld (Byte 12-13):", mcast);
        for (i = 0; i < ntypes; i++) printf(" %04x=%ld", types[i], tcnt[i]);
        printf("\n");
    }
    return 0;
}
