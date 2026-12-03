/*
 * falgw.h - FAL (DAP file access, object 17) in dnhost via falsrv.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FALGW_H
#define FALGW_H

/* register object 17; falsrv = path of the falsrv program, defuser = local
   account for links without access control ("" = refuse them) */
int  falgw_init(const char *falsrv, const char *defuser, int verbose);
/* register object 27 (MAIL-11 receiver); mailsrv = path of the program */
int  mailgw_init(const char *mailsrv, int verbose);
void falgw_poll(void);              /* once per loop round (both services) */

#endif
