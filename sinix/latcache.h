/*
 * latcache.h - persistent LAT node cache (service / node / MAC / rating /
 * last-seen), shared by latcached (writer), latcli (reader) and latgwd.
 *
 * The cache lives in a flat text file (default /var/decnet/nodecache), one
 * entry per line, fields separated by ';' (so the ident may contain blanks,
 * and ';' never clashes with the ':' in a MAC address):
 *
 *     service;node;aa:bb:cc:dd:ee:ff;rating;last_seen;ident
 *
 * last_seen is an absolute Unix time (seconds). When the cache is full a
 * new entry evicts the one with the OLDEST last_seen first.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef LATCACHE_H
#define LATCACHE_H

#define NC_NAMELEN   16         /* matches LAT_NAMELEN */
#define NC_IDENTLEN  63
#define NC_MAX       1024       /* hard cap on remembered nodes */

struct nc_entry {
    char          service[NC_NAMELEN + 1];
    char          node[NC_NAMELEN + 1];
    unsigned char mac[6];
    int           rating;
    unsigned long last_seen;    /* Unix time of the last announcement */
    char          ident[NC_IDENTLEN + 1];
};

/* set the active cap (clamped to 1..NC_MAX); clears the store */
void latcache_init(int max);

/* load entries from path (merging onto what is already held); returns the
   number of entries read, or -1 if the file could not be opened */
int  latcache_load(const char *path);

/* write the store to path atomically (temp file + rename), mode 0644;
   returns 0 on success, -1 on error */
int  latcache_save(const char *path);

/* insert or refresh (service,node): updates mac/rating/ident/last_seen.
   Evicts the oldest-last_seen entry when the store is full. Returns 1 if
   anything changed (so the caller can decide to re-save), else 0 */
int  latcache_touch(const char *service, const char *node,
                    const unsigned char *mac, int rating,
                    const char *ident, unsigned long now);

int  latcache_count(void);
const struct nc_entry *latcache_get(int i);

/* helpers (also useful to callers): "aa:bb:.." <-> 6 bytes */
int  latcache_parse_mac(const char *s, unsigned char *out);
void latcache_fmt_mac(const unsigned char *mac, char *out /* >=18 */);

#endif
