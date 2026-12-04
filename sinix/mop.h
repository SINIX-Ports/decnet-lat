/*
 * mop.h - DEC MOP remote console id/counters and loopback in dnhost.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MOP_H
#define MOP_H

int  mop_init(const char *ifname, int verbose);  /* after dnenv_open; 0 = ok */
void mop_poll(void);                    /* once per loop round (SYSID timer) */
/* a frame from a local client (dnmop): only REQUEST ID, REQUEST COUNTERS
   and loopback; -1 = refused */
int  mop_client_send(unsigned type, const unsigned char *dst,
                     const unsigned char *p, unsigned len);

#endif
