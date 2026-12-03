/*
 * nmlprobe.c - development tool, not installed: send raw NICE requests to
 * the NML object (19) of a node and dump every reply in hex. Used to copy
 * the exact VAX/VMS answer formats for nmlgw.c (parameters, counters).
 *
 *   nmlprobe NODE hex [hex ...]
 *   e.g.  nmlprobe MYVAX 1400000000   SHOW EXECUTOR (summary)
 *         nmlprobe MYVAX 1430000000   SHOW EXECUTOR COUNTERS
 *         nmlprobe MYVAX 1423ff       SHOW KNOWN CIRCUITS CHARACTERISTICS
 *         nmlprobe MYVAX 16041407ff   SHOW KNOWN LINKS (VMS-specific)
 * NICE read information: 14 <option> <entity>; option = perm<<7 | info<<4 |
 * entity type (0 node, 1 line, 3 circuit); info 0 summary, 1 status,
 * 2 characteristics, 3 counters; entity ff known, fe active, fc adjacent,
 * 00 <addr lo hi> one node (0000 = executor).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dnclient.h"
static const unsigned char ver[3] = {4, 0, 0};
int main(int argc, char **argv)
{
	struct dn_connreq req; struct dnc *s; dn_u16 a; int r, i, k;
	unsigned char b[2048], q[256];
	if (argc < 3 || dnc_resolve(argv[1], &a)) return 2;
	memset(&req, 0, sizeof req);
	req.node = a; req.objnum = 19; req.srcname = "NMLPROBE"; req.data = ver; req.datalen = 3;
	if (!(s = dnc_connect(&req, 20000, &r))) { printf("connect: %s\n", dnc_reason_text(r)); return 1; }
	for (k = 2; k < argc; k++) {
		int n = 0; const char *p = argv[k];
		while (p[0] && p[1]) { unsigned v; sscanf(p, "%2x", &v); q[n++] = v; p += 2; }
		printf("== REQ %s\n", argv[k]);
		dnc_write(s, q, n);
		for (;;) {
			long m = dnc_read(s, b, sizeof b, 15000);
			if (m <= 0) { printf("(read %ld)\n", m); break; }
			for (i = 0; i < m; i++) printf("%02x%s", b[i], (i % 32 == 31) ? "\n" : " ");
			printf("\n");
			if ((signed char)b[0] < 0 || (b[0] != 2 && b[0] != 1)) break;   /* done / error */
		}
	}
	dnc_close(s);
	return 0;
}
