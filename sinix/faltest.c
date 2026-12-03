/*
 * faltest.c - test falsrv without network: starts falsrv on a STREAMS pipe
 * (as dnhost's falgw does) and runs Torsten's DAP client (dap/dap.c)
 * against it. Not installed.
 *   faltest ./falsrv account   (account = default account, no password)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../dap/dap.h"

static int fd;
static unsigned char in[9000];
static unsigned inlen;

static int put_frame(int type, const unsigned char *p, unsigned n)
{
	unsigned char h[3];
	h[0] = (unsigned char)(n & 0xff); h[1] = (unsigned char)(n >> 8); h[2] = (unsigned char)type;
	return (write(fd, h, 3) == 3 && (n == 0 || write(fd, p, n) == (int)n)) ? 0 : -1;
}

static int get_frame(int *type, unsigned char *buf, long max, long *len, long tmo)
{
	for (;;) {
		if (inlen >= 3) {
			unsigned n = in[0] | (in[1] << 8);
			if (inlen >= n + 3) {
				*type = in[2];
				*len = (long)n > max ? max : (long)n;
				memcpy(buf, in + 3, (size_t)*len);
				memmove(in, in + n + 3, inlen - n - 3);
				inlen -= n + 3;
				return 1;
			}
		}
		{
			struct pollfd pf; int r;
			pf.fd = fd; pf.events = POLLIN; pf.revents = 0;
			if (poll(&pf, 1, (int)tmo) <= 0) return 0;
			r = (int)read(fd, in + inlen, sizeof in - inlen);
			if (r <= 0) return -1;
			inlen += (unsigned)r;
		}
	}
}

static long l_read(void *ctx, unsigned char *buf, long max, long tmo)
{
	int type; long len, r;
	(void)ctx;
	r = get_frame(&type, buf, max, &len, tmo);
	return r <= 0 ? r : len;
}
static int l_write(void *ctx, const unsigned char *buf, long n)
{
	(void)ctx;
	return put_frame(2, buf, (unsigned)n);
}
static void l_log(void *ctx, const char *m) { (void)ctx; printf("  [dap] %s\n", m); }

static int pr(void *ud, const struct dap_dirent *e)
{
	(void)ud;
	printf("  %-24s %6ld blk %-20s %s\n", e->name, e->blocks, e->created, e->owner);
	return 0;
}
static int wr(void *ud, const unsigned char *p, long n, int text)
{
	(void)ud;
	printf("  | %.*s%s", (int)n, p, text ? "\n" : "");
	return 0;
}

int main(int argc, char **argv)
{
	int p[2], type, rc = 0;
	long len, size;
	unsigned char buf[256];
	struct dap d;
	char name[256];
	static const char *lines[] = { "erste Zeile", "zweite Zeile vom faltest", "Ende" };
	int i;

	if (argc < 3 || pipe(p)) return 2;
	if (fork() == 0) {
		dup2(p[1], 0); close(p[0]); close(p[1]);
		execl(argv[1], "falsrv", argc > 3 ? "-v" : (char *)0, (char *)0);
		_exit(127);
	}
	close(p[1]);
	fd = p[0];
	/* AUTH: no user, no password, default account */
	buf[0] = 0; buf[1] = 0;
	strcpy((char *)buf + 2, argv[2]);
	put_frame(1, buf, (unsigned)(2 + strlen(argv[2]) + 1));
	if (get_frame(&type, buf, sizeof buf, &len, 5000) != 1 || type != 3) {
		printf("login FAILED (type %d)\n", type);
		return 1;
	}
	printf("login ok as %.*s\n", (int)len, buf);

	memset(&d, 0, sizeof d);
	d.read = l_read; d.write = l_write; d.log = l_log; d.ctx = 0;
	d.verbose = argc > 3;
#define T(what, call) do { if (call) { printf("%s: FEHLER %s\n", what, d.error); rc = 1; } else printf("%s: ok\n", what); } while (0)
	T("config", dap_config(&d, 1));
	printf("server ostype %d filesys %d bufsiz %u\n", d.ostype, d.filesys, d.bufsiz);
	T("put FALTEST.TXT (text)", dap_open_write(&d, "FALTEST.TXT", 1, name, sizeof name));
	printf("  server name: %s\n", name);
	for (i = 0; i < 3; i++) dap_write_record(&d, (const unsigned char *)lines[i], (long)strlen(lines[i]));
	T("close write", dap_close_write(&d));
	T("dir *.TXT", dap_directory(&d, "*.TXT", pr, 0));
	T("get FALTEST.TXT;1", dap_get(&d, "FALTEST.TXT;1", wr, 0, &size));
	T("rename -> FALTEST2.TXT", dap_rename(&d, "FALTEST.TXT", "FALTEST2.TXT"));
	T("dir FALTEST*.*", dap_directory(&d, "FALTEST*.*", pr, 0));
	T("erase FALTEST2.TXT;*", dap_erase(&d, "FALTEST2.TXT;*"));
	if (dap_directory(&d, "FALTEST*.*", pr, 0)) printf("dir after erase: %s (erwartet)\n", d.error);
	if (dap_get(&d, "GIBTSNICHT.TXT", wr, 0, &size)) printf("get missing: %s (erwartet)\n", d.error);
	T("dir [.LATBUILD]*.*", dap_directory(&d, "[.LATBUILD]L*.*", pr, 0));
	close(fd);
	return rc;
}
