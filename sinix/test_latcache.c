#include <stdio.h>
#include "latcache.h"

int main(void)
{
    unsigned char m1[6] = {0xaa,0x00,0x04,0x00,0x50,0x5c};
    unsigned char m2[6] = {0x00,0x12,0xd9,0x35,0x2f,0x2c};
    const struct nc_entry *e;
    int i, n;

    latcache_init(1024);
    latcache_touch("MYVAX", "VAXMYVAX", m1, 80, "OpenVMS VAX", 1000);
    latcache_touch("CISCO", "LATSRV",    m2, 64, "cisco lat server", 2000);
    latcache_touch("MYVAX", "VAXMYVAX", m1, 90, "OpenVMS VAX", 3000); /* refresh */
    latcache_save("/tmp/nc.test");

    latcache_init(1024);
    n = latcache_load("/tmp/nc.test");
    printf("loaded=%d count=%d\n", n, latcache_count());
    for (i = 0; (e = latcache_get(i)); i++) {
        char macs[20]; latcache_fmt_mac(e->mac, macs);
        printf("  %-8s %-8s %s r%d ls%lu [%s]\n",
               e->service, e->node, macs, e->rating, e->last_seen, e->ident);
    }

    /* eviction: cap 2, insert 3 -> oldest last_seen (A, ls=10) must go */
    latcache_init(2);
    latcache_touch("A", "N1", m1, 1, "", 10);
    latcache_touch("B", "N2", m2, 1, "", 20);
    latcache_touch("C", "N3", m1, 1, "", 30);
    printf("after-evict count=%d\n", latcache_count());
    for (i = 0; (e = latcache_get(i)); i++)
        printf("  keep %s ls%lu\n", e->service, e->last_seen);
    return 0;
}
