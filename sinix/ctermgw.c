/*
 * ctermgw.c - CTERM host (DECnet object 42) inside dnhost: SET HOST <node>
 * from a VMS system (or any CTERM terminal) lands in a SINIX login.
 *
 * Like latgwd does for LAT, each session is bridged to telnet (default
 * 127.0.0.1:23): telnetd and login do the login and the pty, so no pty
 * handling is needed here.
 *
 * CTERM protocol: Torsten Buelck's portable host side (cterm/ctermh.c).
 * We keep a character read (CTH_CHAR: every key at once, no echo) open all
 * the time, so the SINIX pty echoes and edits - full-screen programs work.
 *
 * Event driven inside dnhost: NSP callbacks (struct dn_object) plus the
 * telnet sockets, watched by dnenv_pump (dnenv_watch). Backpressure: a
 * session's telnet socket is only read while few NSP segments are still
 * unacknowledged (dn_send itself queues without limit).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include "dnenv.h"
#include "ctermgw.h"
#include "../cterm/ctermh.h"

#define MAXCS     8             /* concurrent SET HOST sessions */
#define PEND_MAX  8             /* read telnet only below this many unacked segs */

/* telnet protocol */
#define T_SE   240
#define T_SB   250
#define T_WILL 251
#define T_WONT 252
#define T_DO   253
#define T_DONT 254
#define T_IAC  255
#define O_ECHO  1
#define O_SGA   3
#define O_TTYPE 24

struct cs {
	int used;
	struct dn_link *l;
	struct ctermh h;
	int sock;                   /* telnet; -1 = not (yet) connected */
	int st;                     /* telnet parse state */
	unsigned char sbopt;
	int last_cr;                /* telnet: CR seen, drop a following NUL */
	time_t t0;
	char from[24];              /* remote node, for the log */
	int termlogged;             /* terminal type/size logged once */
	unsigned long tn_in;        /* bytes read from telnet */
	unsigned long ct_out;       /* clean bytes handed to ctermh_write */
	unsigned long errs;         /* failed dn_send / ctermh_write calls */
	int closing;                /* UNBIND sent: disconnect once drained */
	time_t close_t;
	const char *why;
};

static struct cs C[MAXCS];
static char g_target[128] = "127.0.0.1:23";
static char g_term[41] = "vt100";
static int g_verbose;

/* ---------------- session end ---------------- */

static void cs_close(struct cs *c, const char *why, int reason, int disc)
{
	long dur = (long)(time((time_t *)0) - c->t0);

	if (reason >= 0)
		fprintf(stderr, "cterm: session %d from %s closed: %s (reason %d) after %lds\n",
		        (int)(c - C), c->from, why, reason, dur);
	else
		fprintf(stderr, "cterm: session %d from %s closed: %s after %lds\n",
		        (int)(c - C), c->from, why, dur);
	fprintf(stderr, "cterm: session %d bytes: telnet in %lu, to terminal %lu, errors %lu\n",
	        (int)(c - C), c->tn_in, c->ct_out, c->errs);
	if (c->sock >= 0) {
		dnenv_unwatch(c->sock);
		close(c->sock);
		c->sock = -1;
	}
	if (c->l) {
		dn_set_user(c->l, (void *)0);
		if (disc)
			dn_disconnect(c->l, 0, (const dn_u8 *)0, 0);
		c->l = (struct dn_link *)0;
	}
	c->used = 0;
}

/* end from our side: UNBIND to the terminal, telnet closed; the NSP link is
   disconnected by ctermgw_poll once the UNBIND is acknowledged (max 5 s),
   because dn_disconnect sends the DI at once, ahead of unacked data */
static void cs_finish(struct cs *c, const char *why)
{
	ctermh_unbind(&c->h);
	if (c->sock >= 0) {
		dnenv_unwatch(c->sock);
		close(c->sock);
		c->sock = -1;
	}
	c->why = why;
	c->closing = 1;
	c->close_t = time((time_t *)0);
}

void ctermgw_poll(void)
{
	int i;
	for (i = 0; i < MAXCS; i++)
		if (C[i].used && C[i].closing &&
		    (!C[i].l || dn_pending(C[i].l) == 0 ||
		     time((time_t *)0) - C[i].close_t >= 5))
			cs_close(&C[i], C[i].why, -1, 1);
}

/* ---------------- telnet side ---------------- */

static void tn_cmd(int sock, int cmd, int opt)
{
	unsigned char b[3];
	b[0] = T_IAC; b[1] = (unsigned char)cmd; b[2] = (unsigned char)opt;
	write(sock, b, 3);
}

static void tn_ttype(int sock)
{
	unsigned char b[64];
	int k = 0;
	size_t tl = strlen(g_term);
	b[k++] = T_IAC; b[k++] = T_SB; b[k++] = O_TTYPE; b[k++] = 0;   /* IS */
	memcpy(b + k, g_term, tl); k += (int)tl;
	b[k++] = T_IAC; b[k++] = T_SE;
	write(sock, b, (size_t)k);
}

/* clean terminal data -> CTERM WRITEs, counted for the close log */
static void cs_out(struct cs *c, const char *d, int n)
{
	c->ct_out += (unsigned long)n;
	if (ctermh_write(&c->h, d, (long)n) < 0)
		c->errs++;
}

/* telnet bytes from the server: negotiate, strip IAC, pass the clean
   terminal data on as CTERM WRITEs */
static void tn_from_server(struct cs *c, const unsigned char *in, int n)
{
	char clean[2048];
	int ci = 0, i;

	for (i = 0; i < n; i++) {
		unsigned char b = in[i];
		switch (c->st) {
		case 0:
			if (b == T_IAC) c->st = 1;
			else if (b == 0 && c->last_cr) c->last_cr = 0;   /* NVT CR NUL */
			else { clean[ci++] = (char)b; c->last_cr = (b == '\r'); }
			break;
		case 1:
			if (b == T_IAC) { clean[ci++] = (char)T_IAC; c->st = 0; }
			else if (b == T_WILL) c->st = 2;
			else if (b == T_WONT) c->st = 3;
			else if (b == T_DO) c->st = 4;
			else if (b == T_DONT) c->st = 5;
			else if (b == T_SB) c->st = 6;
			else c->st = 0;                     /* GA, NOP, ... */
			break;
		case 2:                                 /* server WILL */
			tn_cmd(c->sock, (b == O_ECHO || b == O_SGA) ? T_DO : T_DONT, b);
			c->st = 0; break;
		case 3:                                 /* server WONT */
			tn_cmd(c->sock, T_DONT, b); c->st = 0; break;
		case 4:                                 /* server DO */
			tn_cmd(c->sock, (b == O_TTYPE || b == O_SGA) ? T_WILL : T_WONT, b);
			c->st = 0; break;
		case 5:                                 /* server DONT */
			tn_cmd(c->sock, T_WONT, b); c->st = 0; break;
		case 6:                                 /* SB: option, then IAC SE */
			c->sbopt = b; c->st = 7; break;
		case 7:
			if (b == T_SE) {
				if (c->sbopt == O_TTYPE) tn_ttype(c->sock);
				c->st = 0;
			}
			break;
		default:
			c->st = 0; break;
		}
		if (ci >= (int)sizeof clean - 2) { cs_out(c, clean, ci); ci = 0; }
	}
	if (ci > 0) cs_out(c, clean, ci);
}

static int tcp_connect(void)
{
	struct sockaddr_in sa;
	char host[128], *colon;
	int s, port = 23;

	strcpy(host, g_target);
	colon = strchr(host, ':');
	if (colon) { *colon = 0; port = atoi(colon + 1); }
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)port);
	sa.sin_addr.s_addr = inet_addr(host);
	if (sa.sin_addr.s_addr == (unsigned long)-1) {
		struct hostent *he = gethostbyname(host);   /* only at session time */
		if (!he) return -1;
		memcpy(&sa.sin_addr, he->h_addr, (size_t)he->h_length);
	}
	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) return -1;
	if (connect(s, (struct sockaddr *)&sa, sizeof sa) < 0) {
		close(s);
		return -1;
	}
	return s;
}

/* dnenv_watch callbacks */
static int tn_want(void *u)
{
	struct cs *c = (struct cs *)u;
	return c->used && c->sock >= 0 && c->l && dn_pending(c->l) < PEND_MAX;
}

static void tn_ready(void *u)
{
	struct cs *c = (struct cs *)u;
	unsigned char buf[2048];
	int n;

	if (!c->used || c->sock < 0)
		return;
	n = (int)read(c->sock, buf, sizeof buf);
	if (n <= 0) {
		cs_finish(c, n == 0 ? "telnet side ended (logout)" : "telnet read error");
		return;
	}
	c->tn_in += (unsigned long)n;
	tn_from_server(c, buf, n);
}

static void start_telnet(struct cs *c)
{
	static const char msg[] = "\r\ncterm: login target not reachable\r\n";

	c->sock = tcp_connect();
	if (c->sock < 0) {
		ctermh_write(&c->h, msg, (long)sizeof msg - 1);
		cs_finish(c, "target connect failed");
		return;
	}
	c->st = 0; c->last_cr = 0;
	if (dnenv_watch(c->sock, tn_want, tn_ready, c) < 0) {
		cs_close(c, "no watch slot", -1, 1);
		return;
	}
	fprintf(stderr, "cterm: session %d from %s -> telnet %s\n",
	        (int)(c - C), c->from, g_target);
	ctermh_read(&c->h, CTH_CHAR, (const char *)0, 0, (const char *)0, 0);
}

/* ---------------- ctermh callbacks ---------------- */

static int h_net_write(void *ctx, const unsigned char *buf, long n)
{
	struct cs *c = (struct cs *)ctx;
	if (!c->l) { c->errs++; return -1; }
	if (dn_send(c->l, buf, (unsigned)n)) { c->errs++; return -1; }
	return 0;
}

/* keys from the terminal -> telnet (IAC doubled), then the next read */
static void h_input(void *ctx, const char *buf, long n, int term)
{
	struct cs *c = (struct cs *)ctx;
	unsigned char out[CTERMH_MAXLINE * 2 + 4];
	long i, o = 0;

	(void)term;
	for (i = 0; i < n && o < (long)sizeof out - 2; i++) {
		out[o++] = (unsigned char)buf[i];
		if ((unsigned char)buf[i] == T_IAC) out[o++] = T_IAC;
	}
	if (c->sock >= 0 && o)
		write(c->sock, out, (size_t)o);
	ctermh_read(&c->h, CTH_CHAR, (const char *)0, 0, (const char *)0, 0);
}

/* ^C / ^Y out of band: hand the character to the pty (^C = intr) */
static void h_interrupt(void *ctx, int ch)
{
	struct cs *c = (struct cs *)ctx;
	unsigned char b = (unsigned char)ch;
	if (c->sock >= 0)
		write(c->sock, &b, 1);
}

static void h_log(void *ctx, const char *msg)
{
	(void)ctx;
	if (g_verbose > 2)              /* config verbose=2 (dnhost -v -v) */
		fprintf(stderr, "cterm: %s\n", msg);
}

/* ---------------- NSP object 42 ---------------- */

static void cg_connect(struct dn_link *l, const struct dn_conninfo *ci)
{
	struct cs *c = (struct cs *)0;
	int i;

	for (i = 0; i < MAXCS; i++)
		if (!C[i].used) { c = &C[i]; break; }
	if (!c) {
		fprintf(stderr, "cterm: connect from %s rejected: all %d sessions busy\n",
		        dn_ntoa(ci->node), MAXCS);
		dn_reject(l, 1, (const dn_u8 *)0, 0);       /* resource allocation */
		return;
	}
	memset(c, 0, sizeof *c);
	c->used = 1;
	c->l = l;
	c->sock = -1;
	c->t0 = time((time_t *)0);
	strcpy(c->from, dn_ntoa(ci->node));
	c->h.net_write = h_net_write;
	c->h.input = h_input;
	c->h.interrupt = h_interrupt;
	c->h.log = h_log;
	c->h.ctx = c;
	c->h.verbose = g_verbose > 2;
	c->h.raw_lf = 1;                    /* pty output is final: no LF -> CR LF */
	ctermh_init(&c->h);
	dn_set_user(l, c);
	dn_accept(l, (const dn_u8 *)0, 0);
	fprintf(stderr, "cterm: session %d from %s accepted\n", (int)(c - C), c->from);
	ctermh_start(&c->h);
}

static void cg_data(struct dn_link *l, const dn_u8 *buf, unsigned len)
{
	struct cs *c = (struct cs *)dn_get_user(l);

	if (!c || !c->used)
		return;
	if (ctermh_net(&c->h, buf, (long)len) < 0) {
		cs_close(c, "terminal ended the session", -1, 1);
		return;
	}
	/* INITIATE exchanged: now the terminal is ready - open the login */
	if (c->used && !c->closing && c->h.ready && c->sock < 0)
		start_telnet(c);
	if (c->used && !c->termlogged && c->h.width) {
		fprintf(stderr, "cterm: session %d terminal %s %dx%d, max message %d\n",
		        (int)(c - C), c->h.termtype[0] ? c->h.termtype : "?",
		        c->h.width, c->h.height, c->h.term_maxmsg);
		c->termlogged = 1;
	}
}

static void cg_disconnect(struct dn_link *l, dn_u16 reason)
{
	struct cs *c = (struct cs *)dn_get_user(l);

	if (c && c->used) {
		c->l = (struct dn_link *)0;         /* gone already: no dn_disconnect */
		if (c->closing)                     /* terminal hung up after our UNBIND */
			cs_close(c, c->why, -1, 0);
		else
			cs_close(c, "link disconnected", (int)reason, 0);
	}
}

static struct dn_object cterm_obj = {
	42, "CTERM", cg_connect, cg_data, cg_disconnect, 0, 0
};

int ctermgw_init(const char *target, const char *term, int verbose)
{
	if (target && *target) {
		strncpy(g_target, target, sizeof g_target - 1);
		g_target[sizeof g_target - 1] = 0;
	}
	if (term && *term) {
		strncpy(g_term, term, sizeof g_term - 1);
		g_term[sizeof g_term - 1] = 0;
	}
	g_verbose = verbose;
	if (dn_register_object(&cterm_obj)) {
		fprintf(stderr, "cterm: object 42 already taken\n");
		return -1;
	}
	fprintf(stderr, "cterm: SET HOST gateway (object 42) -> telnet %s, term %s\n",
	        g_target, g_term);
	return 0;
}
