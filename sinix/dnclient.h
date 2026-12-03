/*
 * dnclient.h - DECnet logical links through the running dnhost (SINIX).
 * Same model as dns_* in dnenv.h; see dnipc.h for the local protocol.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DNCLIENT_H
#define DNCLIENT_H

#include "../core/dn.h"

#define DNC_NO_DNHOST 1001          /* pseudo reasons (not NSP) */
#define DNC_TIMEOUT   1002

struct dnc;
struct dnc *dnc_connect(const struct dn_connreq *req, int timeout_ms, int *reason);
/* one complete NSP message: >0 length, 0 timeout, -1 link gone */
long dnc_read(struct dnc *s, unsigned char *buf, long max, int timeout_ms);
int  dnc_write(struct dnc *s, const unsigned char *buf, long n);
int  dnc_pending(struct dnc *s);    /* a whole message is buffered already */
int  dnc_fd(struct dnc *s);         /* for poll() */
int  dnc_reason(struct dnc *s);     /* disconnect reason once gone */
void dnc_close(struct dnc *s);

int  dnc_aton(const char *s, dn_u16 *out);      /* "23.209" or 23761 */
const char *dnc_ntoa(dn_u16 a);
/* address, number, /etc/decnet.nodes or LAT node cache; 0 = found */
int  dnc_resolve(const char *name, dn_u16 *out);
const char *dnc_reason_text(int r);

#endif
