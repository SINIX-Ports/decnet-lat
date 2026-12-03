/*
 * dnenv.h - run the portable DECnet core on Linux (AF_PACKET) and offer
 * simple blocking calls on top of it, the same model decnet.library will
 * give Amiga programs.
 *
 * Copyright (C) 2026  Torsten Bülck (tuti)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DNENV_H
#define DNENV_H

#include "../core/dn.h"

/* NULL ifname: br0 if it exists, else eth0 */
int  dnenv_open(const char *ifname, dn_u16 addr, int verbose);
void dnenv_pump(int timeout_ms);    /* one round of the event loop */
void dnenv_close(void);
int  dnenv_stopped(void);           /* SIGINT/SIGTERM seen */
/* (SINIX) watch an extra fd in dnenv_pump: ready() when readable, hung up
   or in error; want() (may be NULL) decides per round whether to poll it at
   all (backpressure). 0 = ok, -1 = table full. */
int  dnenv_watch(int fd, int (*want)(void *u), void (*ready)(void *u), void *u);
void dnenv_unwatch(int fd);
/* (SINIX) another DLPI stream on the same interface, bound to ethertype
   type, with multicast mcast (may be NULL) enabled; frames go to input;
   dnenv_send(type, ...) then sends on it. Call after dnenv_open. */
int  dnenv_bind_extra(unsigned type, const unsigned char *mcast,
                      void (*input)(const unsigned char *src, const unsigned char *dst,
                                    const unsigned char *payload, unsigned len));
/* (SINIX) frames/bytes through dnhost's own streams (not the whole card) */
struct dnenv_counters {
    long since;                         /* time() of the start */
    unsigned long rx_bytes, tx_bytes, rx_frames, tx_frames, mc_bytes, mc_frames;
};
void dnenv_get_counters(struct dnenv_counters *c);
void dnenv_get_circuit_counters(struct dnenv_counters *c);   /* DECnet frames only */
int  dn_aton(const char *s, dn_u16 *out);   /* "23.208" -> address */
/* router to use while no router hello is heard; call before dnenv_open */
void dnenv_set_router(dn_u16 addr);
/* use the decnet-gateway tunnel of the DNGW1 client line in linefile
   instead of an interface; statefile keeps the counter epoch (NULL: none).
   Sets *addr to the line's address. Call before dnenv_open. */
int  dnenv_set_gateway(const char *linefile, const char *statefile, dn_u16 *addr);
/* frames of another ethertype (LAT) to input; sending them; our MAC */
void dnenv_other(unsigned type, void (*input)(const unsigned char *src,
                 const unsigned char *dst, const unsigned char *payload, unsigned len));
void dnenv_send(unsigned type, const unsigned char *dst, const unsigned char *payload,
                unsigned len);
void dnenv_mac(unsigned char *mac);

/* blocking logical link */
struct dns;
struct dns *dns_connect(const struct dn_connreq *req, int timeout_ms, int *reason);
/* one complete NSP message: >0 length, 0 timeout, -1 link gone */
/* wait for a connect to object objnum (timeout <0: forever) and accept it;
   further connects are rejected while nobody waits */
struct dns *dns_accept(dn_u8 objnum, int timeout_ms, struct dn_conninfo *ci);
long dns_read(struct dns *s, unsigned char *buf, long max, int timeout_ms);
int  dns_write(struct dns *s, const unsigned char *buf, long n);
void dns_close(struct dns *s);
int  dns_reason(struct dns *s);     /* disconnect reason once gone */

#endif
