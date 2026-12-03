/*
 * ctermgw.h - CTERM host (object 42) for dnhost: SET HOST -> telnet login.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef CTERMGW_H
#define CTERMGW_H

/* register object 42; target "host:port" (default 127.0.0.1:23), term as
   reported to telnetd (default vt100); NULL/"" = default. 0 = ok */
int ctermgw_init(const char *target, const char *term, int verbose);
/* once per event-loop round: finishes sessions that are being closed */
void ctermgw_poll(void);

#endif
