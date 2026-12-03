/*
 * dnnodes.c - read the node database of another DECnet node through NML
 * (object 19, NICE "read information"), like NCP SHOW / LIST KNOWN NODES,
 * from SINIX through the running dnhost.
 *
 * Usage: dnnodes [-u user] [-p password] [-P] [-o file] [-v] NODE
 *   -P  permanent database (LIST) instead of the volatile one (SHOW)
 *   -o  also write the named nodes as "NAME area.node" lines - the format
 *       of /etc/decnet.nodes, which dnlogin/dndir/... use for names
 *       ("-" = stdout; written via a temp file and rename)
 *   -u  user (password then asked for without echo), -p password
 *       (visible in ps), NODE"user password" also works
 *   -v  verbose (NICE messages)
 *
 * NML protocol: Torsten Buelck's portable client (nml/nml.c), usage
 * following his dntool "nodes".
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include "dnclient.h"
#include "../nml/nml.h"

static FILE *outf;
static long named;

static long link_read(void *ctx, unsigned char *buf, long max, long timeout)
{
	return dnc_read((struct dnc *)ctx, buf, max, (int)timeout);
}

static int link_write(void *ctx, const unsigned char *buf, long n)
{
	return dnc_write((struct dnc *)ctx, buf, n);
}

static void n_log(void *ctx, const char *msg)
{
	(void)ctx;
	fprintf(stderr, "nml: %s\n", msg);
}

static int print_node(void *ud, unsigned addr, const char *name, int exec, int state)
{
	static const char *states[] = { "on", "off", "shut", "restricted",
	                                "reachable", "unreachable" };
	char a[16];

	(void)ud;
	sprintf(a, "%u.%u", addr >> 10, addr & 1023);
	printf("%-8s %-9s %s%s\n", name[0] ? name : "-", a,
	       state >= 0 && state <= 5 ? states[state] : "-", exec ? " (executor)" : "");
	if (outf && name[0]) {
		fprintf(outf, "%-8s %s\n", name, a);
		named++;
	}
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: dnnodes [-u user] [-p password] [-P] [-o file] [-v] NODE\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *user = 0, *pass = 0, *ofile = 0;
	char nodename[64], u[40], pw[40], tmp[256];
	struct dn_connreq req;
	struct nml n;
	struct dnc *s;
	dn_u16 node;
	int i, permanent = 0, verbose = 0, reason, count;
	const char *arg, *q;
	time_t now;

	for (i = 1; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
		if (!strcmp(argv[i], "-v")) verbose++;
		else if (!strcmp(argv[i], "-P")) permanent = 1;
		else if (!strcmp(argv[i], "-u") && i + 1 < argc) user = argv[++i];
		else if (!strcmp(argv[i], "-p") && i + 1 < argc) pass = argv[++i];
		else if (!strcmp(argv[i], "-o") && i + 1 < argc) ofile = argv[++i];
		else usage();
	}
	if (i != argc - 1) usage();
	arg = argv[i];

	/* NODE or NODE"user password" (a trailing :: is allowed) */
	u[0] = pw[0] = 0;
	strncpy(nodename, arg, sizeof nodename - 1);
	nodename[sizeof nodename - 1] = 0;
	if (strstr(nodename, "::")) *strstr(nodename, "::") = 0;
	if ((q = strchr(nodename, '"')) != 0) {
		char ac[96], *sp, *e;
		strncpy(ac, q + 1, sizeof ac - 1); ac[sizeof ac - 1] = 0;
		if ((e = strchr(ac, '"')) != 0) *e = 0;
		if ((sp = strchr(ac, ' ')) != 0) { *sp++ = 0; strncpy(pw, sp, sizeof pw - 1); pw[sizeof pw - 1] = 0; }
		strncpy(u, ac, sizeof u - 1); u[sizeof u - 1] = 0;
		nodename[q - nodename] = 0;
	}
	if (dnc_resolve(nodename, &node)) {
		fprintf(stderr, "dnnodes: unknown node %s\n", nodename);
		return 2;
	}
	if (user && !u[0]) { strncpy(u, user, sizeof u - 1); u[sizeof u - 1] = 0; }
	if (pass && !pw[0]) { strncpy(pw, pass, sizeof pw - 1); pw[sizeof pw - 1] = 0; }
	if (u[0] && !pw[0] && !pass) {
		char *p = getpass("Password: ");
		if (p) { strncpy(pw, p, sizeof pw - 1); pw[sizeof pw - 1] = 0; }
	}

	if (ofile) {
		if (!strcmp(ofile, "-")) outf = stdout;
		else {
			sprintf(tmp, "%.240s.%ld", ofile, (long)getpid());
			if (!(outf = fopen(tmp, "w"))) { perror(tmp); return 1; }
		}
		now = time((time_t *)0);
		fprintf(outf, "# DECnet node names (NAME area.node), read with dnnodes from %s\n"
		        "# (%s database), %s", nodename, permanent ? "permanent" : "volatile",
		        ctime(&now));
	}

	memset(&req, 0, sizeof req);
	req.node = node;
	req.objnum = NML_OBJECT;
	req.srcname = "DNNODES";
	req.user = u;
	req.password = pw;
	req.data = nml_version;
	req.datalen = 3;
	s = dnc_connect(&req, 30000, &reason);
	memset(pw, 0, sizeof pw);
	if (!s) {
		fprintf(stderr, "dnnodes: connect to NML on %s failed: %s (%d)\n",
		        dnc_ntoa(node), dnc_reason_text(reason), reason);
		if (outf && outf != stdout) { fclose(outf); unlink(tmp); }
		return 1;
	}
	memset(&n, 0, sizeof n);
	n.read = link_read;
	n.write = link_write;
	n.log = n_log;
	n.ctx = s;
	n.verbose = verbose;
	printf("Known nodes of %s (%s), %s database:\n\n", nodename, dnc_ntoa(node),
	       permanent ? "permanent" : "volatile");
	count = nml_known_nodes(&n, permanent, print_node, (void *)0);
	dnc_close(s);
	if (count < 0) {
		fprintf(stderr, "dnnodes: %s\n", n.error);
		if (outf && outf != stdout) { fclose(outf); unlink(tmp); }
		return 1;
	}
	printf("\n%d nodes.\n", count);
	if (outf && outf != stdout) {
		if (fclose(outf) != 0 || rename(tmp, ofile) != 0) {
			perror(ofile);
			unlink(tmp);
			return 1;
		}
		chmod(ofile, 0644);
		fprintf(stderr, "%ld named nodes written to %s\n", named, ofile);
	}
	return 0;
}
