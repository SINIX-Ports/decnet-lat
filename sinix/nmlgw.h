/*
 * nmlgw.h - NML server (network management listener, object 19) in dnhost.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef NMLGW_H
#define NMLGW_H

/* nodename = executor name (may be 0), ifname = interface (circuit name) */
int nmlgw_init(const char *nodename, const char *ifname, int verbose);

#endif
