/*
 * dnfal.c - file access to other DECnet nodes (DAP / FAL, object 17) from
 * SINIX, through the running dnhost. One program, called by its name:
 *
 *   dndir  [opt] NODE::[spec]           directory (default *.*)
 *   dntype [opt] NODE::spec             show a file on stdout
 *   dncopy [opt] NODE::spec [local]     fetch a file (default: its name)
 *   dncopy [opt] local NODE::[spec]     send a file (default: its name)
 *   dndel  [opt] NODE::spec             delete (VMS: give the version, ;*)
 *   dnren  [opt] NODE::old new          rename (new: name on the same node)
 *   dnfal  dir|type|copy|del ...        the same with a command word
 *
 * Access control like VMS: NODE"user password"::spec, or -u user (the
 * password is then asked for without echo, so it never shows in ps).
 * Without either the remote uses its default DECnet account.
 *
 * Options: -u user, -p password (visible in ps - better leave it out),
 *          -a  send as text lines (records without LF; default: binary
 *              records), -n  no DAP blocking (some servers need it),
 *          -v  verbose (DAP messages)
 *
 * DAP protocol: Torsten Buelck's portable client (dap/dap.c), usage
 * following his dntool. NODE as in dnlogin: area.node, address number,
 * or a name from /etc/decnet.nodes or the LAT node cache.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dnclient.h"
#include "../dap/dap.h"

static const char *prog;

static long link_read(void *ctx, unsigned char *buf, long max, long timeout)
{
	return dnc_read((struct dnc *)ctx, buf, max, (int)timeout);
}

static int link_write(void *ctx, const unsigned char *buf, long n)
{
	return dnc_write((struct dnc *)ctx, buf, n);
}

static void d_log(void *ctx, const char *msg)
{
	(void)ctx;
	fprintf(stderr, "dap: %s\n", msg);
}

static double now(void)
{
	struct timeval tv;
	gettimeofday(&tv, (struct timezone *)0);
	return tv.tv_sec + tv.tv_usec / 1e6;
}

/* split NODE["user password"]::spec; 0 = ok */
struct remote {
	dn_u16 node;
	char nodename[64];
	char user[40], pass[40];
	const char *spec;
};

static int parse_remote(const char *arg, struct remote *r)
{
	const char *c = strstr(arg, "::"), *q;
	size_t n;

	if (!c) return -1;
	n = (size_t)(c - arg);
	q = memchr(arg, '"', n);
	if (q) {                                /* NODE"user password" */
		const char *e = memchr(q + 1, '"', (size_t)(c - q - 1));
		char ac[96], *sp;
		size_t al;
		if (!e) return -1;
		al = (size_t)(e - q - 1);
		if (al >= sizeof ac) al = sizeof ac - 1;
		memcpy(ac, q + 1, al); ac[al] = 0;
		sp = strchr(ac, ' ');
		if (sp) { *sp++ = 0; strncpy(r->pass, sp, sizeof r->pass - 1); }
		strncpy(r->user, ac, sizeof r->user - 1);
		n = (size_t)(q - arg);
	}
	if (n == 0 || n >= sizeof r->nodename) return -1;
	memcpy(r->nodename, arg, n); r->nodename[n] = 0;
	if (dnc_resolve(r->nodename, &r->node)) {
		fprintf(stderr, "%s: unknown node %s\n", prog, r->nodename);
		return -2;
	}
	r->spec = c + 2;
	return 0;
}

static int print_entry(void *ud, const struct dap_dirent *e)
{
	int *count = (int *)ud;
	if (*count == 0)
		printf("Directory of %s%s\n\n", e->volume, e->directory);
	printf("%-30s %8ld %-20s %s\n", e->name, e->blocks, e->created, e->owner);
	(*count)++;
	return 0;
}

struct out { FILE *f; long bytes, records, size; };   /* size: announced, 0 = unknown */

static int write_record(void *ud, const unsigned char *p, long n, int text)
{
	struct out *o = (struct out *)ud;
	/* files that are no multiple of 512 arrive as fixed 512-byte records,
	   the last one padded; the attributes told the exact length */
	if (!text && n == 512 && o->size > o->bytes && o->size - o->bytes < n)
		n = o->size - o->bytes;
	if (n > 0 && fwrite(p, 1, (size_t)n, o->f) != (size_t)n)
		return 1;
	if (text)
		fputc('\n', o->f);
	o->bytes += n;
	o->records++;
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
	    "usage: dndir  [-u user] NODE::[spec]\n"
	    "       dntype [-u user] NODE::spec\n"
	    "       dncopy [-u user] [-a] NODE::spec [local] | local NODE::[spec]\n"
	    "       dndel  [-u user] NODE::spec\n"
	    "       dnren  [-u user] NODE::old new\n"
	    "       (or: dnfal dir|type|copy|del|ren ...)  NODE\"user password\"::spec also works\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *cmd, *user = 0, *pass = 0, *a1, *a2;
	struct remote r;
	struct dn_connreq req;
	struct dnc *s;
	struct dap *d;
	int i, verbose = 0, text = 0, blocking = 1, reason, rc = 1, put = 0;
	double t0;

	prog = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
	cmd = !strcmp(prog, "dndir") ? "dir" : !strcmp(prog, "dntype") ? "type" :
	      !strcmp(prog, "dncopy") ? "copy" : !strcmp(prog, "dndel") ? "del" : !strcmp(prog, "dnren") ? "ren" : 0;
	i = 1;
	if (!cmd) {
		if (argc < 2) usage();
		cmd = argv[i++];
	}
	for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
		if (!strcmp(argv[i], "-v")) verbose++;
		else if (!strcmp(argv[i], "-a")) text = 1;
		else if (!strcmp(argv[i], "-n")) blocking = 0;
		else if (!strcmp(argv[i], "-u") && i + 1 < argc) user = argv[++i];
		else if (!strcmp(argv[i], "-p") && i + 1 < argc) pass = argv[++i];
		else usage();
	}
	if (i >= argc) usage();
	a1 = argv[i];
	a2 = i + 1 < argc ? argv[i + 1] : 0;
	if (i + 2 < argc) usage();

	memset(&r, 0, sizeof r);
	if (!strcmp(cmd, "copy") && !strstr(a1, "::")) {
		if (!a2) usage();
		put = 1;                            /* local -> NODE:: */
		i = parse_remote(a2, &r);
	} else
		i = parse_remote(a1, &r);
	if (i == -1) {
		fprintf(stderr, "%s: expected NODE::spec\n", prog);
		return 2;
	}
	if (i) return 2;
	if (strcmp(cmd, "dir") && strcmp(cmd, "type") && strcmp(cmd, "copy") && strcmp(cmd, "del") &&
	    strcmp(cmd, "ren"))
		usage();
	if (!strcmp(cmd, "ren") && !a2) usage();
	if (user && !r.user[0]) strncpy(r.user, user, sizeof r.user - 1);
	if (pass && !r.pass[0]) strncpy(r.pass, pass, sizeof r.pass - 1);
	if (r.user[0] && !r.pass[0] && !pass) {
		char *pw = getpass("Password: ");
		if (pw) strncpy(r.pass, pw, sizeof r.pass - 1);
	}

	memset(&req, 0, sizeof req);
	req.node = r.node;
	req.objnum = DAP_OBJECT;
	req.srcname = "DNFAL";
	req.user = r.user;
	req.password = r.pass;
	t0 = now();
	s = dnc_connect(&req, 30000, &reason);
	memset(r.pass, 0, sizeof r.pass);
	if (!s) {
		fprintf(stderr, "%s: connect to %s failed: %s (%d)\n", prog, dnc_ntoa(r.node),
		        dnc_reason_text(reason), reason);
		return 1;
	}
	d = (struct dap *)calloc(1, sizeof *d);
	d->read = link_read;
	d->write = link_write;
	d->log = d_log;
	d->ctx = s;
	d->verbose = verbose;

	if (dap_config(d, blocking)) {
		fprintf(stderr, "%s: %s\n", prog, d->error);
	} else if (!strcmp(cmd, "dir")) {
		int count = 0;
		if (dap_directory(d, r.spec[0] ? r.spec : "*.*", print_entry, &count) == 0) {
			printf("\nTotal of %d file%s.\n", count, count == 1 ? "" : "s");
			rc = 0;
		} else
			fprintf(stderr, "%s: %s\n", prog, d->error);
	} else if (!strcmp(cmd, "type")) {
		struct out o;
		memset(&o, 0, sizeof o);
		o.f = stdout;
		if (dap_get(d, r.spec, write_record, &o, &o.size) == 0) rc = 0;
		else fprintf(stderr, "%s: %s\n", prog, d->error);
	} else if (!strcmp(cmd, "ren")) {
		const char *to = strstr(a2, "::") ? strstr(a2, "::") + 2 : a2;
		if (dap_rename(d, r.spec, to) == 0) { printf("renamed %s::%s to %s\n", r.nodename, r.spec, to); rc = 0; }
		else fprintf(stderr, "%s: %s\n", prog, d->error);
	} else if (!strcmp(cmd, "del")) {
		if (dap_erase(d, r.spec) == 0) { printf("deleted %s::%s\n", r.nodename, r.spec); rc = 0; }
		else fprintf(stderr, "%s: %s\n", prog, d->error);
	} else if (put) {
		const char *remote = r.spec[0] ? r.spec : 0;
		unsigned char buf[DAP_MAXREC + 1];
		char name[256];
		long bytes = 0, records = 0;
		FILE *f;

		if (!remote) {
			remote = strrchr(a1, '/');
			remote = remote ? remote + 1 : a1;
		}
		name[0] = 0;
		if (!(f = fopen(a1, "r"))) {
			perror(a1);
		} else if (dap_open_write(d, remote, text, name, sizeof name)) {
			fprintf(stderr, "%s: %s\n", prog, d->error);
			fclose(f);
		} else {
			rc = 0;
			for (;;) {
				long n;
				if (text) {                     /* one line = one record */
					if (!fgets((char *)buf, DAP_MAXREC + 1, f)) break;
					n = (long)strlen((char *)buf);
					if (n > 0 && buf[n - 1] == '\n') n--;
				} else {
					n = (long)fread(buf, 1, DAP_MAXREC, f);
					if (n <= 0) break;
				}
				if (dap_write_record(d, buf, n)) {
					fprintf(stderr, "%s: %s\n", prog, d->error);
					rc = 1;
					break;
				}
				bytes += n;
				records++;
			}
			fclose(f);
			if (dap_close_write(d)) {
				fprintf(stderr, "%s: %s\n", prog, d->error);
				rc = 1;
			}
			if (!rc) {
				double t = now() - t0;
				printf("%s -> %s::%s: %ld bytes, %ld records in %.1f s\n", a1,
				       r.nodename, name[0] ? name : remote, bytes, records, t);
			}
		}
	} else {                                    /* fetch */
		const char *local = a2;
		struct out o;
		static char nm[256];

		if (!local) {
			const char *p = r.spec, *q;
			for (q = r.spec; *q; q++)
				if (*q == ']' || *q == ':' || *q == '/' || *q == '>')
					p = q + 1;
			strncpy(nm, p, sizeof nm - 1);
			if (strchr(nm, ';')) *strchr(nm, ';') = 0;   /* drop the VMS version */
			local = nm;
		}
		memset(&o, 0, sizeof o);
		if (!(o.f = fopen(local, "w"))) {
			perror(local);
		} else {
			if (dap_get(d, r.spec, write_record, &o, &o.size) == 0) {
				double t = now() - t0;
				printf("%s::%s -> %s: %ld bytes, %ld records in %.1f s\n",
				       r.nodename, r.spec, local, o.bytes, o.records, t);
				rc = 0;
			} else
				fprintf(stderr, "%s: %s\n", prog, d->error);
			fclose(o.f);
		}
	}
	dnc_close(s);
	free(d);
	return rc;
}
