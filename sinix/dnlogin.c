/*
 * dnlogin.c - CTERM terminal session from SINIX to another DECnet node
 * (the SINIX counterpart of VMS SET HOST): dnlogin MYVAX
 *
 * The link goes through the running dnhost (local DECnet API, dnclient.c);
 * the CTERM terminal side (line editing, echo, reads) is Torsten Buelck's
 * cterm.c, the loop follows his dntool "login".
 *
 * Usage: dnlogin [-t termtype] [-v] NODE
 *   NODE: area.node, address number (area*1024+node), or a name from
 *         /etc/decnet.nodes or the LAT node cache
 *   -t   terminal type reported to the host (default VT100; VMS knows
 *        VT100, VT102, VT200). For full-screen programs VMS still wants
 *        SET TERMINAL/INQUIRE: CTERM carries no CRT capabilities.
 *   Ctrl-] ends the session.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/time.h>
#include <termios.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __STDC__
#include <sys/ioctl.h>
#endif

#include "dnclient.h"
#include "../cterm/cterm.h"

static long now_ms(void)
{
	struct timeval tv;
	gettimeofday(&tv, (struct timezone *)0);
	return (long)(tv.tv_sec % 100000L) * 1000L + (long)(tv.tv_usec / 1000);
}

static int t_net_write(void *ctx, const unsigned char *buf, long n)
{
	return dnc_write((struct dnc *)ctx, buf, n);
}

static void t_term_write(void *ctx, const char *buf, long n)
{
	(void)ctx;
	if (write(1, buf, (size_t)n) < 0)
		return;
}

static void t_log(void *ctx, const char *msg)
{
	(void)ctx;
	fprintf(stderr, "[%s]\r\n", msg);
}

static void term_size(int *w, int *h)
{
	char *e;
	*w = 80; *h = 24;
#ifdef TIOCGWINSZ
	{
		struct winsize ws;
		if (ioctl(0, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
			*w = ws.ws_col; *h = ws.ws_row;
		}
	}
#endif
	if ((e = getenv("COLUMNS")) != 0 && atoi(e) > 0) *w = atoi(e);
	if ((e = getenv("LINES")) != 0 && atoi(e) > 0) *h = atoi(e);
}

int main(int argc, char **argv)
{
	struct dn_connreq req;
	struct termios old, raw;
	struct cterm c;
	unsigned char buf[2048];
	const char *termtype = "VT100";
	struct dnc *s;
	dn_u16 node;
	int reason, tty = isatty(0), rc = 0, verbose = 0, i;
	long n;

	for (i = 1; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "-v")) verbose++;
		else if (!strcmp(argv[i], "-t") && i + 1 < argc) termtype = argv[++i];
		else break;
	}
	if (i != argc - 1) {
		fprintf(stderr, "usage: %s [-t termtype] [-v] NODE\n", argv[0]);
		return 2;
	}
	if (dnc_resolve(argv[i], &node)) {
		fprintf(stderr, "%s: unknown node %s (area.node, number, or name from\n"
		        "/etc/decnet.nodes / LAT node cache)\n", argv[0], argv[i]);
		return 2;
	}

	memset(&req, 0, sizeof req);
	req.node = node;
	req.objnum = CTERM_OBJECT;
	req.srcname = "DNLOGIN";
	s = dnc_connect(&req, 30000, &reason);
	if (!s) {
		fprintf(stderr, "connect to %s failed: %s (%d)\n", dnc_ntoa(node),
		        dnc_reason_text(reason), reason);
		return 1;
	}
	memset(&c, 0, sizeof c);
	c.net_write = t_net_write;
	c.term_write = t_term_write;
	c.log = t_log;
	c.ctx = s;
	c.verbose = verbose;
	strcpy(c.revision, "SINIX");
	strncpy(c.termtype, termtype, sizeof c.termtype - 1);
	term_size(&c.width, &c.height);
	cterm_init(&c);

	if (tty) {
		tcgetattr(0, &old);
		raw = old;
		raw.c_iflag &= ~(BRKINT | INLCR | ICRNL | IXON);
		raw.c_iflag |= IGNBRK;
		raw.c_oflag &= ~OPOST;
		raw.c_lflag &= ~(ICANON | ISIG | ECHO | ECHONL | IEXTEN);
		raw.c_cc[VMIN] = 1;
		raw.c_cc[VTIME] = 0;
		tcsetattr(0, TCSANOW, &raw);
		fprintf(stderr, "Connected to %s. Escape character is '^]'.\r\n", dnc_ntoa(node));
	}
	for (;;) {
		struct pollfd pf[2];
		long t = now_ms();

		pf[0].fd = 0; pf[0].events = POLLIN; pf[0].revents = 0;
		pf[1].fd = dnc_fd(s); pf[1].events = POLLIN; pf[1].revents = 0;
		if (!dnc_pending(s))
			poll(pf, 2, 20);
		if (dnc_pending(s) || (pf[1].revents & (POLLIN | POLLHUP | POLLERR))) {
			while ((n = dnc_read(s, buf, sizeof buf, 0)) > 0)
				if (cterm_net(&c, buf, n) < 0)
					break;
			if (n < 0 || c.unbound) {
				if (!c.unbound) rc = 1;
				break;
			}
		}
		if (pf[0].revents & POLLIN) {
			char kb[256];
			long k = (long)read(0, kb, sizeof kb), j;
			if (k <= 0)
				break;
			for (j = 0; j < k && kb[j] != 0x1d; j++)
				;
			cterm_keys(&c, kb, j);
			if (j < k)
				break;                      /* Ctrl-] */
		}
		n = now_ms() - t;
		cterm_tick(&c, n < 0 ? 20 : n);
	}
	if (tty)
		tcsetattr(0, TCSANOW, &old);
	fprintf(stderr, "\r\n%s\n", c.unbound ? "Session ended by the host." :
	        rc ? "Link lost." : "Session closed.");
	dnc_close(s);
	return rc;
}
