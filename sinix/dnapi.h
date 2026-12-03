/*
 * dnapi.h - local DECnet API of dnhost (UNIX domain socket, see dnipc.h).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DNAPI_H
#define DNAPI_H

int  dnapi_init(const char *path, int verbose);  /* NULL = DNIPC_PATH; 0 = ok */
void dnapi_poll(void);                           /* once per loop round */
void dnapi_close(void);
/* (SINIX) hand a received MOP frame to the clients tapping MOP */
void dnapi_mop(unsigned type, const unsigned char *src, const unsigned char *dst,
               const unsigned char *p, unsigned len);

#endif
