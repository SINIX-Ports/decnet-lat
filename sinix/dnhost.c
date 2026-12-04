/*
 * dnhost.c - run the portable DECnet core on Linux as a node offering the
 * built-in objects (MIRROR). Needs root / CAP_NET_RAW.
 *
 * Usage: dnhost [-i iface] [-a area.node] [-r router] [-v] [-G linefile [-S statefile]]
 *               [-C host:port [-T term]] [-F falsrv [-D account]] [-M mailsrv]
 *               [-L [-N name]] [-O]
 *               [-P dir [-Q formats] [-X stations] [-Y]]
 *   default: -i br0 (falls back to eth0) -a 23.269
 *   -C  (SINIX) also run the CTERM host, object 42: SET HOST to this node
 *       is bridged to telnet host:port (e.g. 127.0.0.1:23 = local login);
 *       -T is the terminal type reported to telnetd (default vt100)
 *   -F  (SINIX) FAL file access, object 17: falsrv program to start per
 *       session; -D local account for links without user/password
 *       (default: such links are refused)
 *   -M  (SINIX) MAIL-11 receiver, object 27: mailsrv program per session
 *   -L  (SINIX) NML server, object 19: answers NCP TELL <node> SHOW ...
 *       (read only); -N executor node name it reports
 *   -O  (SINIX) MOP: answer REQUEST ID / REQUEST COUNTERS, periodic SYSTEM
 *       ID, loopback forwarding (mop.c)
 *   -P  (SINIX) MOP downline load server with image directory dir
 *       (implies -O); -Q formats mop,aout,elf; -X MACs allowed to load
 *       (comma list, default all); -Y direct requests only, no volunteering
 *   (SINIX) always: local DECnet API on /var/decnet/dnhost.sock for client
 *       programs such as dnlogin (dnapi.c)
 *
 * Copyright (C) 2026  Torsten Bülck (tuti)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <unistd.h>

#include "dnenv.h"
#include "ctermgw.h"
#include "dnapi.h"
#include "falgw.h"
#include "nmlgw.h"
#include "mop.h"
#include "mopload.h"

int main(int argc, char **argv)
{
	const char *ifname = NULL, *gwline = NULL, *gwstate = NULL;
	const char *ctarget = NULL, *cterm_term = NULL;
	const char *falsrv = NULL, *faldef = NULL, *mailsrv = NULL, *nodename = NULL;
	dn_u16 addr = (23 << 10) | 269, router;
	int c, verbose = 1, nml = 0, mop = 0, volunteer = 1;
	const char *ldir = NULL, *lfmt = NULL, *lsta = NULL;

	while ((c = getopt(argc, argv, "i:a:r:vG:S:C:T:F:D:M:LN:OP:Q:X:Y")) != -1) {
		switch (c) {
		case 'i': ifname = optarg; break;
		case 'a':
			if (dn_aton(optarg, &addr)) {
				fprintf(stderr, "bad address %s\n", optarg);
				return 1;
			}
			break;
		case 'r':
			if (dn_aton(optarg, &router)) {
				fprintf(stderr, "bad router %s\n", optarg);
				return 1;
			}
			dnenv_set_router(router);
			break;
		case 'v': verbose++; break;
		case 'G': gwline = optarg; break;
		case 'S': gwstate = optarg; break;
		case 'C': ctarget = optarg; break;
		case 'T': cterm_term = optarg; break;
		case 'F': falsrv = optarg; break;
		case 'D': faldef = optarg; break;
		case 'M': mailsrv = optarg; break;
		case 'L': nml = 1; break;
		case 'N': nodename = optarg; break;
		case 'O': mop = 1; break;
		case 'P': ldir = optarg; mop = 1; break;
		case 'Q': lfmt = optarg; break;
		case 'X': lsta = optarg; break;
		case 'Y': volunteer = 0; break;
		default:
			fprintf(stderr, "usage: %s [-i iface] [-a area.node] [-r router] [-v] [-G linefile [-S statefile]] [-C host:port [-T term]] [-F falsrv [-D account]] [-M mailsrv] [-L [-N name]] [-O] [-P dir [-Q formats] [-X stations] [-Y]]\n", argv[0]);
			return 1;
		}
	}
	setvbuf(stderr, NULL, _IOLBF, 0);
	if (gwline && dnenv_set_gateway(gwline, gwstate, &addr))
		return 1;
	if (dnenv_open(ifname, addr, verbose))
		return 1;
	dn_mirror_init();
	if (ctarget)
		ctermgw_init(ctarget, cterm_term, verbose);
	if (falsrv)
		falgw_init(falsrv, faldef, verbose);
	if (mailsrv)
		mailgw_init(mailsrv, verbose);
	if (nml)
		nmlgw_init(nodename, ifname, verbose);
	if (mop && mop_init(ifname, verbose))
		mop = 0;
	if (mop && ldir && mopload_init(ldir, lfmt, lsta, volunteer, nodename, verbose))
		ldir = NULL;
	dnapi_init((const char *)0, verbose);
	fprintf(stderr, "dnhost: node %s\n", dn_ntoa(addr));
	while (!dnenv_stopped()) {
		dnenv_pump(100);
		if (ctarget)
			ctermgw_poll();
		dnapi_poll();
		if (mop)
			mop_poll();
		if (ldir)
			mopload_poll();
		if (falsrv || mailsrv)
			falgw_poll();
	}
	dnapi_close();
	dnenv_close();
	fprintf(stderr, "dnhost: stopped\n");
	return 0;
}
