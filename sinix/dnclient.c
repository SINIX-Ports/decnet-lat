/*
 * dnclient.c - client side of the local DECnet API (see dnipc.h): blocking
 * logical links through the running dnhost, with the same calls as the
 * dns_* API of Torsten's dnenv, so his tools port over almost unchanged.
 *
 * Also: node names. dnc_resolve() takes "area.node", a plain address
 * number (area*1024+node, as VMS wants it), or a name from the file in
 * $DNNODES, then /etc/decnet.nodes ("NAME area.node" per line; dnnodes -o
 * writes this format), then the LAT node cache
 * (a node whose MAC is the DECnet MAC AA-00-04-00-lo-hi has that address).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dnclient.h"
#include "dnipc.h"

struct dnc {
	int fd;
	int reason;                     /* once gone */
	int gone;
	unsigned char in[DNIPC_MAXMSG + 3];
	unsigned inlen;
};

static int put_frame(int fd, int type, const unsigned char *p, unsigned n)
{
	unsigned char h[3];
	h[0] = (unsigned char)(n & 0xff); h[1] = (unsigned char)(n >> 8); h[2] = (unsigned char)type;
	if (write(fd, h, 3) != 3) return -1;
	if (n && write(fd, p, n) != (int)n) return -1;
	return 0;
}

/* next complete frame: 1 = got one (type, payload into buf), 0 = timeout,
   -1 = connection lost */
static int get_frame(struct dnc *s, int *type, unsigned char *buf, long max,
                     long *len, int timeout_ms)
{
	for (;;) {
		if (s->inlen >= 3) {
			unsigned n = s->in[0] | (s->in[1] << 8);
			if (n > DNIPC_MAXMSG) return -1;
			if (s->inlen >= n + 3) {
				*type = s->in[2];
				*len = (long)n > max ? max : (long)n;
				memcpy(buf, s->in + 3, (size_t)*len);
				memmove(s->in, s->in + n + 3, s->inlen - n - 3);
				s->inlen -= n + 3;
				return 1;
			}
		}
		{
			struct pollfd pf;
			int r;
			pf.fd = s->fd; pf.events = POLLIN; pf.revents = 0;
			r = poll(&pf, 1, timeout_ms);
			if (r == 0) return 0;
			if (r < 0) { if (errno == EINTR) continue; return -1; }
			r = (int)read(s->fd, s->in + s->inlen, sizeof s->in - s->inlen);
			if (r <= 0) return -1;
			s->inlen += (unsigned)r;
		}
	}
}

static unsigned add_str(unsigned char *p, unsigned o, const char *s)
{
	size_t l = s ? strlen(s) : 0;
	if (l > 39) l = 39;
	if (l) memcpy(p + o, s, l);
	p[o + l] = 0;
	return o + (unsigned)l + 1;
}

struct dnc *dnc_connect(const struct dn_connreq *req, int timeout_ms, int *reason)
{
	struct sockaddr_un a;
	struct dnc *s;
	unsigned char p[256], buf[DNIPC_MAXMSG];
	unsigned o = 3, dl;
	int type, r;
	long len;

	if (reason) *reason = 0;
	signal(SIGPIPE, SIG_IGN);       /* a closed link must not kill the client */
	if (!(s = (struct dnc *)calloc(1, sizeof *s))) { if (reason) *reason = 1; return 0; }
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, getenv("DNIPC") ? getenv("DNIPC") : DNIPC_PATH);
	if ((s->fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0 ||
	    connect(s->fd, (struct sockaddr *)&a, sizeof a) < 0) {
		if (s->fd >= 0) close(s->fd);
		free(s);
		if (reason) *reason = DNC_NO_DNHOST;
		return 0;
	}
	p[0] = (unsigned char)(req->node & 0xff);
	p[1] = (unsigned char)(req->node >> 8);
	p[2] = req->objnum;
	o = add_str(p, o, req->objname);
	o = add_str(p, o, req->user);
	o = add_str(p, o, req->password);
	o = add_str(p, o, req->account);
	o = add_str(p, o, req->srcname);
	dl = req->datalen > 16 ? 16 : req->datalen;
	p[o++] = (unsigned char)dl;
	if (dl) memcpy(p + o, req->data, dl);
	o += dl;
	if (put_frame(s->fd, DNIPC_CONNECT, p, o) < 0) {
		dnc_close(s);
		if (reason) *reason = DNC_NO_DNHOST;
		return 0;
	}
	r = get_frame(s, &type, buf, sizeof buf, &len, timeout_ms);
	if (r == 1 && type == DNIPC_CONFIRM)
		return s;
	if (reason)
		*reason = r == 1 && type == DNIPC_GONE && len >= 2 ? (buf[0] | (buf[1] << 8))
		        : r == 0 ? DNC_TIMEOUT : DNC_NO_DNHOST;
	s->gone = 1;                    /* dnhost has closed it already: no DISC */
	dnc_close(s);
	return 0;
}

long dnc_read(struct dnc *s, unsigned char *buf, long max, int timeout_ms)
{
	int type, r;
	long len;

	if (s->gone) return -1;
	for (;;) {
		r = get_frame(s, &type, buf, max, &len, timeout_ms);
		if (r <= 0) {
			if (r < 0) s->gone = 1;
			return r;
		}
		if (type == DNIPC_DATA) return len;
		if (type == DNIPC_GONE) {
			s->reason = len >= 2 ? (buf[0] | (buf[1] << 8)) : 0;
			s->gone = 1;
			return -1;
		}
	}
}

int dnc_write(struct dnc *s, const unsigned char *buf, long n)
{
	if (s->gone) return -1;
	return put_frame(s->fd, DNIPC_DATA, buf, (unsigned)n);
}

int dnc_pending(struct dnc *s)
{
	return s->inlen >= 3 && s->inlen >= (unsigned)(s->in[0] | (s->in[1] << 8)) + 3u;
}

int  dnc_fd(struct dnc *s) { return s->fd; }
int  dnc_reason(struct dnc *s) { return s->reason; }

void dnc_close(struct dnc *s)
{
	if (!s) return;
	if (s->fd >= 0) {
		if (!s->gone) put_frame(s->fd, DNIPC_DISC, (const unsigned char *)0, 0);
		close(s->fd);
	}
	free(s);
}

/* ---------------- addresses and names ---------------- */

int dnc_aton(const char *s, dn_u16 *out)
{
	unsigned long a, n;
	char *e;

	if (!s || !*s) return -1;
	a = strtoul(s, &e, 10);
	if (*e == '.') {
		n = strtoul(e + 1, &e, 10);
		if (*e || a < 1 || a > 63 || n < 1 || n > 1023) return -1;
		*out = (dn_u16)((a << 10) | n);
		return 0;
	}
	if (*e || a < 1025 || a > 65535) return -1;       /* plain number */
	*out = (dn_u16)a;
	return 0;
}

const char *dnc_ntoa(dn_u16 a)
{
	static char b[12];
	sprintf(b, "%u.%u", (unsigned)(a >> 10), (unsigned)(a & 1023));
	return b;
}

static int name_eq(const char *a, const char *b)
{
	while (*a && *b) {
		int x = *a, y = *b;
		if (x >= 'a' && x <= 'z') x -= 32;
		if (y >= 'a' && y <= 'z') y -= 32;
		if (x != y) return 0;
		a++; b++;
	}
	return *a == *b;
}

int dnc_resolve(const char *name, dn_u16 *out)
{
	FILE *f;
	char line[256], n1[64], n2[64];
	char *p, *q;

	const char *files[2];
	int k;

	if (dnc_aton(name, out) == 0) return 0;
	/* $DNNODES (private list), then /etc/decnet.nodes: NAME area.node */
	files[0] = getenv("DNNODES");
	files[1] = "/etc/decnet.nodes";
	for (k = 0; k < 2; k++) {
		if (!files[k] || !(f = fopen(files[k], "r"))) continue;
		while (fgets(line, sizeof line, f))
			if (line[0] != '#' && sscanf(line, "%63s %63s", n1, n2) == 2 &&
			    name_eq(n1, name) && dnc_aton(n2, out) == 0) {
				fclose(f);
				return 0;
			}
		fclose(f);
	}
	/* LAT node cache: service;node;mac;... - DECnet MACs give the address */
	if ((f = fopen("/var/decnet/nodecache", "r")) != 0) {
		while (fgets(line, sizeof line, f)) {
			unsigned m[6];
			if (line[0] == '#') continue;
			if (!(p = strchr(line, ';'))) continue;
			q = strchr(p + 1, ';');
			if (!q) continue;
			*q = 0;
			if (!name_eq(p + 1, name)) continue;
			if (sscanf(q + 1, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6 &&
			    m[0] == 0xaa && m[1] == 0 && m[2] == 4 && m[3] == 0) {
				*out = (dn_u16)(m[4] | (m[5] << 8));
				fclose(f);
				return 0;
			}
		}
		fclose(f);
	}
	return -1;
}

const char *dnc_reason_text(int r)
{
	switch (r) {
	case 0:  return "no error";
	case 1:  return "resource allocation failure";
	case 2:  return "destination node does not exist";
	case 3:  return "node shutting down";
	case 4:  return "destination object does not exist";
	case 5:  return "invalid object name";
	case 6:  return "object too busy";
	case 7:  return "unspecified error";
	case 8:  return "third party aborted the link";
	case 9:  return "user abort";
	case 21: return "invalid connect";
	case 24: return "flow control violation";
	case 32: return "too many connections to node";
	case 33: return "too many connections to object";
	case 34: return "access not permitted";
	case 36: return "invalid account";
	case 38: return "object aborted";
	case 39: return "no path to destination node";
	case 40: return "link aborted (data loss)";
	case 41: return "logical link does not exist";
	case 42: return "disconnect complete";
	case DNC_NO_DNHOST: return "dnhost not running (no local DECnet)";
	case DNC_TIMEOUT:   return "timeout, no answer";
	default: return "unknown reason";
	}
}
