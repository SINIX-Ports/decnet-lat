/*
 * dnapi.c - local DECnet API of dnhost (SINIX): client programs get
 * outgoing logical links through a UNIX domain socket (see dnipc.h).
 *
 * Event driven like the rest of dnhost: the listening socket and the client
 * sockets are watched by dnenv_pump (dnenv_watch). Output to a client is
 * non-blocking with a queue, flushed by dnapi_poll every loop round, so a
 * client that stops reading can never block dnhost; one that falls too far
 * behind is cut off. Input from a client is only read while the link has
 * few unacknowledged segments (backpressure).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dnenv.h"
#include "dnipc.h"
#include "dnapi.h"
#include "mop.h"

#define MAXCL     16
#define PEND_MAX  8                 /* read client only below this many unacked */
#define OUTQ      65536             /* per client; beyond that: cut off */

struct cl {
	int fd;                         /* -1 = free slot */
	struct dn_link *l;
	int state;                      /* 0 waiting CONNECT, 1 connecting, 2 up, 3 closing */
	unsigned char in[DNIPC_MAXMSG + 3];
	unsigned inlen;
	unsigned char *out;
	unsigned outlen;
	int mop;                        /* MOP tap instead of a link */
};

static struct cl CL[MAXCL];
static int lfd = -1;
static char g_path[108];
static int g_verbose;

static void cl_free(struct cl *c)
{
	if (c->fd >= 0) {
		dnenv_unwatch(c->fd);
		close(c->fd);
	}
	if (c->l) {
		dn_set_user(c->l, (void *)0);
		dn_disconnect(c->l, 0, (const dn_u8 *)0, 0);
	}
	free(c->out);
	memset(c, 0, sizeof *c);
	c->fd = -1;
}

static void cl_flush(struct cl *c)
{
	while (c->outlen > 0) {
		int w = (int)write(c->fd, c->out, c->outlen);
		if (w <= 0) {
			if (w < 0 && errno == EAGAIN) return;
			cl_free(c);                     /* client gone */
			return;
		}
		memmove(c->out, c->out + w, c->outlen - (unsigned)w);
		c->outlen -= (unsigned)w;
	}
	if (c->state == 3)
		cl_free(c);                         /* GONE delivered */
}

/* queue one frame to the client */
static void cl_send(struct cl *c, int type, const unsigned char *p, unsigned n)
{
	if (c->fd < 0) return;
	if (n > DNIPC_MAXMSG) n = DNIPC_MAXMSG;
	if (c->outlen + n + 3 > OUTQ) {
		fprintf(stderr, "dnapi: client %d does not read - cut off\n", (int)(c - CL));
		cl_free(c);
		return;
	}
	if (!c->out && !(c->out = malloc(OUTQ))) { cl_free(c); return; }
	c->out[c->outlen] = (unsigned char)(n & 0xff);
	c->out[c->outlen + 1] = (unsigned char)(n >> 8);
	c->out[c->outlen + 2] = (unsigned char)type;
	memcpy(c->out + c->outlen + 3, p, n);
	c->outlen += n + 3;
	cl_flush(c);
}

/* ---------------- NSP side (handler of the outgoing links) ---------------- */

static void api_connected(struct dn_link *l, const dn_u8 *data, unsigned len)
{
	struct cl *c = (struct cl *)dn_get_user(l);
	if (!c) return;
	c->state = 2;
	if (g_verbose)
		fprintf(stderr, "dnapi: client %d link to %s up\n", (int)(c - CL), dn_ntoa(dn_link_node(l)));
	cl_send(c, DNIPC_CONFIRM, data, len);
}

static void api_data(struct dn_link *l, const dn_u8 *buf, unsigned len)
{
	struct cl *c = (struct cl *)dn_get_user(l);
	if (c) cl_send(c, DNIPC_DATA, buf, len);
}

static void api_disconnect(struct dn_link *l, dn_u16 reason)
{
	struct cl *c = (struct cl *)dn_get_user(l);
	unsigned char r[2];
	if (!c) return;
	c->l = (struct dn_link *)0;             /* gone: no dn_disconnect any more */
	if (g_verbose)
		fprintf(stderr, "dnapi: client %d link gone, reason %u\n", (int)(c - CL), (unsigned)reason);
	r[0] = (unsigned char)(reason & 0xff);
	r[1] = (unsigned char)(reason >> 8);
	c->state = 3;
	cl_send(c, DNIPC_GONE, r, 2);           /* frees the slot once written */
}

static struct dn_object api_obj = {
	0, "DNAPI", 0, api_data, api_disconnect, 0, api_connected
};

/* ---------------- client side ---------------- */

/* next NUL-terminated string in p[*o..n), "" if missing */
static const char *take(const unsigned char *p, unsigned n, unsigned *o)
{
	const char *s = (const char *)p + *o;
	while (*o < n && p[*o]) (*o)++;
	if (*o >= n) return "";
	(*o)++;
	return s;
}

static void do_connect(struct cl *c, const unsigned char *p, unsigned n)
{
	struct dn_connreq req;
	unsigned o = 3, dlen;
	unsigned char r[2];

	if (n < 3) { r[0] = 21; r[1] = 0; c->state = 3; cl_send(c, DNIPC_GONE, r, 2); return; }
	memset(&req, 0, sizeof req);
	req.node = (dn_u16)(p[0] | (p[1] << 8));
	req.objnum = p[2];
	req.objname = take(p, n, &o);
	req.user = take(p, n, &o);
	req.password = take(p, n, &o);
	req.account = take(p, n, &o);
	req.srcname = take(p, n, &o);
	dlen = o < n ? p[o++] : 0;
	if (o + dlen > n) dlen = n - o;
	req.data = dlen ? p + o : (const dn_u8 *)0;
	req.datalen = dlen;
	if (!req.srcname[0]) req.srcname = (const char *)0;
	c->l = dn_connect(&req, &api_obj);
	if (!c->l) {
		r[0] = 1; r[1] = 0;                 /* resource allocation */
		c->state = 3;
		cl_send(c, DNIPC_GONE, r, 2);
		return;
	}
	dn_set_user(c->l, c);
	c->state = 1;
	if (g_verbose)
		fprintf(stderr, "dnapi: client %d connect to %s object %u%s%s\n", (int)(c - CL),
		        dn_ntoa(req.node), (unsigned)req.objnum,
		        req.objname[0] ? " " : "", req.objname);
}

static void do_frame(struct cl *c, int type, const unsigned char *p, unsigned n)
{
	switch (type) {
	case DNIPC_CONNECT:
		if (c->state == 0 && !c->mop) do_connect(c, p, n);
		break;
	case DNIPC_MOPTAP:
		if (c->state == 0) c->mop = 1;
		break;
	case DNIPC_MOPSEND:
		if (c->mop && n > 8)
			mop_client_send((unsigned)(p[0] | (p[1] << 8)), p + 2, p + 8, n - 8);
		break;
	case DNIPC_DATA:
		if (c->state == 2 && c->l) dn_send(c->l, p, n);
		break;
	case DNIPC_DISC:
		cl_free(c);
		break;
	}
}

static int cl_want(void *u)
{
	struct cl *c = (struct cl *)u;
	if (c->fd < 0 || c->state == 3) return 0;
	if (c->l && dn_pending(c->l) >= PEND_MAX) return 0;
	return 1;
}

static void cl_ready(void *u)
{
	struct cl *c = (struct cl *)u;
	int r;

	if (c->fd < 0) return;
	r = (int)read(c->fd, c->in + c->inlen, sizeof c->in - c->inlen);
	if (r <= 0) {
		if (r < 0 && errno == EAGAIN) return;
		cl_free(c);                         /* client closed: disconnect link */
		return;
	}
	c->inlen += (unsigned)r;
	while (c->fd >= 0 && c->inlen >= 3) {
		unsigned n = c->in[0] | (c->in[1] << 8);
		if (n > DNIPC_MAXMSG) { cl_free(c); return; }
		if (c->inlen < n + 3) break;
		do_frame(c, c->in[2], c->in + 3, n);
		if (c->fd < 0) return;
		memmove(c->in, c->in + n + 3, c->inlen - n - 3);
		c->inlen -= n + 3;
	}
}

static void on_accept(void *u)
{
	int fd, i, fl;
	(void)u;

	fd = accept(lfd, (struct sockaddr *)0, (int *)0);
	if (fd < 0) return;
	for (i = 0; i < MAXCL; i++)
		if (CL[i].fd < 0) break;
	if (i == MAXCL) { close(fd); return; }
	memset(&CL[i], 0, sizeof CL[i]);
	CL[i].fd = fd;
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	if (dnenv_watch(fd, cl_want, cl_ready, &CL[i]) < 0) { close(fd); CL[i].fd = -1; }
}

int dnapi_init(const char *path, int verbose)
{
	struct sockaddr_un a;
	int i;

	for (i = 0; i < MAXCL; i++) CL[i].fd = -1;
	g_verbose = verbose > 1;
	strncpy(g_path, path && *path ? path : DNIPC_PATH, sizeof g_path - 1);
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, g_path);
	unlink(g_path);
	if ((lfd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0 ||
	    bind(lfd, (struct sockaddr *)&a, sizeof a) < 0 || listen(lfd, 5) < 0) {
		perror("dnapi: socket");
		if (lfd >= 0) close(lfd);
		lfd = -1;
		return -1;
	}
	chmod(g_path, 0666);                    /* every local user may use DECnet */
	dnenv_watch(lfd, (int (*)(void *))0, on_accept, (void *)0);
	fprintf(stderr, "dnapi: local DECnet API on %s\n", g_path);
	return 0;
}

void dnapi_poll(void)
{
	int i;
	for (i = 0; i < MAXCL; i++)
		if (CL[i].fd >= 0 && CL[i].outlen > 0)
			cl_flush(&CL[i]);
}

void dnapi_close(void)
{
	int i;
	for (i = 0; i < MAXCL; i++)
		if (CL[i].fd >= 0) cl_free(&CL[i]);
	if (lfd >= 0) {
		dnenv_unwatch(lfd);
		close(lfd);
		unlink(g_path);
		lfd = -1;
	}
}

/* (SINIX) a MOP frame for the tapping clients (dnmop) */
void dnapi_mop(unsigned type, const unsigned char *src, const unsigned char *dst,
               const unsigned char *p, unsigned len)
{
	unsigned char b[1600];
	int i;
	if (len > sizeof b - 14) return;
	b[0] = (unsigned char)(type & 0xff);
	b[1] = (unsigned char)(type >> 8);
	memcpy(b + 2, src, 6);
	memcpy(b + 8, dst, 6);
	memcpy(b + 14, p, len);
	for (i = 0; i < MAXCL; i++)
		if (CL[i].fd >= 0 && CL[i].mop)
			cl_send(&CL[i], DNIPC_MOPRECV, b, len + 14);
}
