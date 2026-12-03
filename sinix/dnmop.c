/*
 * dnmop.c - MOP tool through the running dnhost (needs mop_enable=yes):
 *
 *   dnmop id       TARGET        REQUEST ID, show the SYSTEM ID
 *   dnmop counters TARGET        REQUEST COUNTERS, show the data link counters
 *   dnmop loop     TARGET [n]    loopback test (n frames, default 5)
 *   dnmop image    FILE          check a boot image as the load server sees it
 *   dnmop loadtest SWID          act as a booting station: REQUEST PROGRAM to
 *                                the load multicast, load the whole image
 *                                from the volunteering server, show checksum
 *   dnmop list     [seconds]     inventory: REQUEST ID to the console
 *                                multicast and to every station known from
 *                                /etc/decnet.nodes and the LAT node cache,
 *                                then one line per SYSTEM ID (default 8 s)
 *
 * TARGET: node name, area.node, number, or a MAC (08-00-2B-.. / 08:00:2b:..).
 * dnhost sends only REQUEST ID, REQUEST COUNTERS and loopback frames for
 * clients, so dnmop needs no privileges.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dnclient.h"
#include "dnipc.h"
#include "mopdev.h"
#include "mopimg.h"

static int fd = -1;
static unsigned char in[DNIPC_MAXMSG + 3];
static unsigned inlen;
static const unsigned char rc_mcast[6] = { 0xab, 0x00, 0x00, 0x02, 0x00, 0x00 };

static long now_ms(void)
{
	struct timeval tv;
	gettimeofday(&tv, (struct timezone *)0);
	return tv.tv_sec * 1000L + tv.tv_usec / 1000;
}

static int ipc_open(void)
{
	struct sockaddr_un a;
	unsigned char h[3];
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, DNIPC_PATH);
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0 ||
	    connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
		fprintf(stderr, "dnmop: dnhost not running (%s)\n", DNIPC_PATH);
		return -1;
	}
	h[0] = 0; h[1] = 0; h[2] = DNIPC_MOPTAP;
	return write(fd, h, 3) == 3 ? 0 : -1;
}

static void mop_send(unsigned type, const unsigned char *dst, const unsigned char *p, unsigned n)
{
	unsigned char b[1600];
	unsigned len = n + 8;
	b[0] = (unsigned char)(len & 0xff); b[1] = (unsigned char)(len >> 8); b[2] = DNIPC_MOPSEND;
	b[3] = (unsigned char)(type & 0xff); b[4] = (unsigned char)(type >> 8);
	memcpy(b + 5, dst, 6);
	memcpy(b + 11, p, n);
	write(fd, b, len + 3);
}

/* next MOP frame until deadline: type, src, payload; 0 = timeout */
static int mop_recv(long deadline, unsigned *type, unsigned char *src, unsigned char **p, unsigned *n)
{
	static unsigned char frame[DNIPC_MAXMSG];
	for (;;) {
		struct pollfd pf;
		long left;
		int r;
		while (inlen >= 3) {
			unsigned len = in[0] | (in[1] << 8);
			int t = in[2];
			if (inlen < len + 3) break;
			memcpy(frame, in + 3, len);
			memmove(in, in + len + 3, inlen - len - 3);
			inlen -= len + 3;
			if (t == DNIPC_MOPRECV && len >= 14) {
				*type = frame[0] | (frame[1] << 8);
				memcpy(src, frame + 2, 6);
				*p = frame + 14;
				*n = len - 14;
				return 1;
			}
		}
		left = deadline - now_ms();
		if (left <= 0) return 0;
		pf.fd = fd; pf.events = POLLIN;
		if (poll(&pf, 1, (int)left) <= 0) continue;
		r = (int)read(fd, in + inlen, sizeof in - inlen);
		if (r <= 0) { fprintf(stderr, "dnmop: dnhost closed the connection\n"); exit(1); }
		inlen += (unsigned)r;
	}
}

static const char *fmac(const unsigned char *m)
{
	static char b[4][20];
	static int k;
	k = (k + 1) & 3;
	sprintf(b[k], "%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
	return b[k];
}

/* ---- names: /etc/decnet.nodes and LAT node cache ---- */

#define MAXST 600
static struct st { unsigned char mac[6]; char name[17]; } st[MAXST];
static int nst;

static void st_add(const unsigned char *mac, const char *name)
{
	int i;
	for (i = 0; i < nst; i++) if (!memcmp(st[i].mac, mac, 6)) return;
	if (nst >= MAXST) return;
	memcpy(st[nst].mac, mac, 6);
	strncpy(st[nst].name, name, 16); st[nst].name[16] = 0;
	nst++;
}

static void st_load(void)
{
	char line[256], n1[64], n2[64], *p, *q;
	unsigned char mac[6];
	FILE *f;
	dn_u16 a;
	if ((f = fopen("/etc/decnet.nodes", "r")) != 0) {
		while (fgets(line, sizeof line, f))
			if (line[0] != '#' && sscanf(line, "%63s %63s", n1, n2) == 2 && dnc_aton(n2, &a) == 0) {
				mac[0] = 0xaa; mac[1] = 0; mac[2] = 4; mac[3] = 0;
				mac[4] = (unsigned char)(a & 0xff); mac[5] = (unsigned char)(a >> 8);
				st_add(mac, n1);
			}
		fclose(f);
	}
	if ((f = fopen("/var/decnet/nodecache", "r")) != 0) {
		while (fgets(line, sizeof line, f)) {
			unsigned m[6];
			int i;
			if (line[0] == '#' || !(p = strchr(line, ';')) || !(q = strchr(p + 1, ';'))) continue;
			*q = 0;
			if (sscanf(q + 1, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) continue;
			for (i = 0; i < 6; i++) mac[i] = (unsigned char)m[i];
			st_add(mac, p + 1);
		}
		fclose(f);
	}
}

static const char *st_name(const unsigned char *mac)
{
	int i;
	for (i = 0; i < nst; i++) if (!memcmp(st[i].mac, mac, 6)) return st[i].name;
	return "";
}

static int name_eq(const char *a, const char *b)
{
	for (; *a && *b; a++, b++) {
		int x = *a, y = *b;
		if (x >= 'a' && x <= 'z') x -= 32;
		if (y >= 'a' && y <= 'z') y -= 32;
		if (x != y) return 0;
	}
	return *a == *b;
}

static int parse_target(const char *s, unsigned char *mac)
{
	unsigned m[6];
	dn_u16 a;
	int i;
	if (sscanf(s, "%x-%x-%x-%x-%x-%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6 ||
	    sscanf(s, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
		for (i = 0; i < 6; i++) mac[i] = (unsigned char)m[i];
		return 0;
	}
	if (dnc_resolve(s, &a) == 0) {
		mac[0] = 0xaa; mac[1] = 0; mac[2] = 4; mac[3] = 0;
		mac[4] = (unsigned char)(a & 0xff); mac[5] = (unsigned char)(a >> 8);
		return 0;
	}
	/* a LAT node cache name with a non-DECnet MAC (DECserver ...) */
	st_load();
	for (i = 0; i < nst; i++)
		if (name_eq(st[i].name, s)) { memcpy(mac, st[i].mac, 6); return 0; }
	return -1;
}

/* ---- SYSTEM ID ---- */

static const char *devname(int code, int sh)
{
	int i;
	for (i = 0; mopdev[i].code >= 0; i++)
		if (mopdev[i].code == code) return sh ? mopdev[i].s : mopdev[i].name;
	return "?";
}

struct sid {
	int ver[3], func, dev;
	char sw[64], name[17];
	unsigned char hwa[6];
	int has_hwa;
	long dnaddr;
};

static void sid_parse(const unsigned char *p, unsigned n, struct sid *s)
{
	unsigned mlen = p[0] | (p[1] << 8), o = 6;
	memset(s, 0, sizeof *s);
	s->dev = -1; s->func = -1; s->dnaddr = -1;
	if (mlen + 2 < n) n = mlen + 2;
	while (o + 3 <= n) {
		unsigned t = p[o] | (p[o + 1] << 8), l = p[o + 2];
		const unsigned char *v = p + o + 3;
		if (o + 3 + l > n) break;
		switch (t) {
		case 1: if (l >= 3) { s->ver[0] = v[0]; s->ver[1] = v[1]; s->ver[2] = v[2]; } break;
		case 2: if (l >= 2) s->func = v[0] | (v[1] << 8); break;
		case 7: if (l >= 6) { memcpy(s->hwa, v, 6); s->has_hwa = 1; } break;
		case 100: if (l >= 1) s->dev = v[0]; break;
		case 200:
			if (l >= 1 && v[0] > 0 && v[0] < 0xfe && v[0] < l && v[0] < sizeof s->sw) {
				memcpy(s->sw, v + 1, v[0]); s->sw[v[0]] = 0;
			} else if (l >= 1 && v[0] == 0xff) strcpy(s->sw, "(standard operating system)");
			else if (l >= 1 && v[0] == 0xfe) strcpy(s->sw, "(maintenance system)");
			break;
		case 103:                           /* DECserver: software version */
			if (!s->sw[0] && l < sizeof s->sw) { memcpy(s->sw, v, l); s->sw[l] = 0; }
			break;
		case 104: if (l >= 2) s->dnaddr = v[0] | (v[1] << 8); break;
		case 105: if (l < sizeof s->name) { memcpy(s->name, v, l); s->name[l] = 0; } break;
		}
		o += 3 + l;
	}
}

static void sid_show(const unsigned char *src, const unsigned char *p, unsigned n)
{
	static const char *fn[8] = { "loop", "dump", "primary loader", "multi-block loader",
	                             "boot", "console carrier", "data link counters",
	                             "console carrier reservation" };
	struct sid s;
	int i, first = 1;
	sid_parse(p, n, &s);
	printf("System ID from %s %s\n", fmac(src), st_name(src));
	printf("  Maintenance version   %d.%d.%d\n", s.ver[0], s.ver[1], s.ver[2]);
	if (s.func >= 0) {
		printf("  Functions            ");
		for (i = 0; i < 8; i++) if (s.func & (1 << i)) { printf("%s %s", first ? "" : ",", fn[i]); first = 0; }
		printf("\n");
	}
	if (s.has_hwa) printf("  Hardware address      %s\n", fmac(s.hwa));
	if (s.dev >= 0) printf("  Device                %d = %s (%s)\n", s.dev, devname(s.dev, 1), devname(s.dev, 0));
	if (s.sw[0]) printf("  Software              %s\n", s.sw);
	if (s.dnaddr >= 0) printf("  DECnet address        %ld.%ld\n", s.dnaddr >> 10, s.dnaddr & 1023);
	if (s.name[0]) printf("  Node name             %s\n", s.name);
}

/* ---- commands ---- */

static int cmd_id(const unsigned char *mac)
{
	unsigned char m[8], src[6], *p;
	unsigned type, n, receipt = (unsigned)(now_ms() & 0xffff);
	long dl = now_ms() + 3000;
	m[0] = 4; m[1] = 0; m[2] = 5; m[3] = 0;
	m[4] = (unsigned char)(receipt & 0xff); m[5] = (unsigned char)(receipt >> 8);
	mop_send(0x6002, mac, m, 6);
	while (mop_recv(dl, &type, src, &p, &n))
		if (type == 0x6002 && n >= 3 && p[2] == 7 && !memcmp(src, mac, 6)) {
			sid_show(src, p, n);
			return 0;
		}
	printf("%s: no SYSTEM ID (no MOP station there, or it does not answer)\n", fmac(mac));
	return 1;
}

static unsigned long g32(const unsigned char *p)
{
	return (unsigned long)p[0] | ((unsigned long)p[1] << 8) | ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static int cmd_counters(const unsigned char *mac)
{
	static const char *n4[9] = { "Bytes received", "Bytes sent", "Frames received", "Frames sent",
	                             "Multicast bytes received", "Multicast frames received",
	                             "Frames sent, initially deferred", "Frames sent, single collision",
	                             "Frames sent, multiple collisions" };
	static const char *n2[8] = { "Send failures", "Send failure reasons (bitmap)", "Receive failures",
	                             "Receive failure reasons (bitmap)", "Unrecognized frame destination",
	                             "Data overruns", "System buffer unavailable", "User buffer unavailable" };
	unsigned char m[8], src[6], *p;
	unsigned type, n, receipt = (unsigned)(now_ms() & 0xffff), o;
	long dl = now_ms() + 3000;
	int i;
	m[0] = 3; m[1] = 0; m[2] = 9;
	m[3] = (unsigned char)(receipt & 0xff); m[4] = (unsigned char)(receipt >> 8);
	mop_send(0x6002, mac, m, 5);
	while (mop_recv(dl, &type, src, &p, &n))
		if (type == 0x6002 && n >= 3 && p[2] == 11 && !memcmp(src, mac, 6)) {
			if (n < 5 + 54) { printf("short COUNTERS message (%u bytes)\n", n); return 1; }
			o = 5;
			printf("Counters from %s %s\n", fmac(src), st_name(src));
			printf("  %-34s %u\n", "Seconds since last zeroed", p[o] | (p[o + 1] << 8));
			o += 2;
			for (i = 0; i < 9; i++, o += 4) printf("  %-34s %lu\n", n4[i], g32(p + o));
			for (i = 0; i < 8; i++, o += 2) printf("  %-34s %u\n", n2[i], p[o] | (p[o + 1] << 8));
			return 0;
		}
	printf("%s: no COUNTERS answer\n", fmac(mac));
	return 1;
}

static int cmd_loop(const unsigned char *mac, int count)
{
	unsigned char f[80], src[6], *p;
	unsigned type, n;
	int i, ok = 0;
	for (i = 0; i < count; i++) {
		unsigned receipt = (unsigned)((now_ms() + i) & 0xffff);
		long t0 = now_ms(), dl = t0 + 2000;
		int got = 0;
		memset(f, 0, sizeof f);
		f[0] = 0; f[1] = 0;                 /* skip count */
		f[2] = 2; f[3] = 0;                 /* forward data ... */
		/* f[4..9] = 0: dnhost puts our MAC there */
		f[10] = 1; f[11] = 0;               /* ... then reply */
		f[12] = (unsigned char)(receipt & 0xff); f[13] = (unsigned char)(receipt >> 8);
		memcpy(f + 14, "SINIX DECnetLAT MOP loopback test data", 38);
		mop_send(0x9000, mac, f, 52);
		while (!got && mop_recv(dl, &type, src, &p, &n)) {
			unsigned skip, off;
			if (type != 0x9000 || n < 4) continue;
			skip = p[0] | (p[1] << 8);
			off = 2 + skip;
			if (off + 4 <= n && p[off] == 1 && (p[off + 2] | (p[off + 3] << 8)) == receipt) got = 1;
		}
		if (got) { ok++; printf("loop %d: reply from %s in %ld ms\n", i + 1, fmac(src), now_ms() - t0); }
		else printf("loop %d: no reply\n", i + 1);
	}
	printf("%d of %d looped back\n", ok, count);
	return ok == count ? 0 : 1;
}

static int cmd_list(int secs)
{
	unsigned char m[8], src[6], *p, seen[256][6];
	unsigned type, n;
	int i, nseen = 0;
	long dl;
	st_load();
	m[0] = 4; m[1] = 0; m[2] = 5; m[3] = 0; m[4] = 0; m[5] = 0;
	mop_send(0x6002, rc_mcast, m, 6);
	for (i = 0; i < nst; i++) {             /* unicast to every known station */
		struct pollfd pf;
		mop_send(0x6002, st[i].mac, m, 6);
		pf.fd = -1; pf.events = 0;
		poll(&pf, 0, 20);
	}
	printf("%-17s  %-6s  %-16s  %-4s %s\n", "Station", "Name", "DECnet/Node", "Dev", "Software / functions");
	dl = now_ms() + secs * 1000L;
	while (mop_recv(dl, &type, src, &p, &n)) {
		struct sid s;
		char dn[40];
		int k;
		if (type != 0x6002 || n < 3 || p[2] != 7) continue;
		for (k = 0; k < nseen; k++) if (!memcmp(seen[k], src, 6)) break;
		if (k < nseen) continue;
		if (nseen < 256) memcpy(seen[nseen++], src, 6);
		sid_parse(p, n, &s);
		dn[0] = 0;
		if (s.dnaddr >= 0) sprintf(dn, "%ld.%ld", s.dnaddr >> 10, s.dnaddr & 1023);
		else if (src[0] == 0xaa && src[1] == 0 && src[2] == 4 && src[3] == 0)
			sprintf(dn, "%d.%d", (src[4] | (src[5] << 8)) >> 10, (src[4] | (src[5] << 8)) & 1023);
		if (s.name[0]) { strcat(dn, " "); strcat(dn, s.name); }
		printf("%-17s  %-6.6s  %-16.16s  %-4s %s%s%s\n", fmac(src), st_name(src), dn,
		       s.dev >= 0 ? devname(s.dev, 1) : "-", s.sw,
		       s.sw[0] ? " " : "", (s.func >= 0 && (s.func & 0x10)) ? "[boot]" : "");
		fflush(stdout);
	}
	printf("%d station(s) answered (+ this one, which does not hear itself)\n", nseen);
	return 0;
}

/* ---- downline load: image check and test load ---- */

static unsigned long cksum_add(unsigned long s, const unsigned char *p, long n)
{
	while (n-- > 0) s = ((s << 1) | (s >> 31 & 1)) ^ *p++;     /* rotate-xor, 32 bit */
	return s & 0xffffffffUL;
}

static int cmd_image(const char *path)
{
	struct mopimg im;
	char why[80];
	unsigned char b[4096];
	unsigned long pos = 0, s = 0;
	long n;
	int i;
	if (img_open(path, IMG_ALL, &im, why, sizeof why)) { printf("%s: %s\n", path, why); return 1; }
	printf("%s: %s\n  load address %08lx, transfer address %08lx, %lu bytes in %d segment(s)\n",
	       path, im.kind, im.loadaddr, im.xferaddr, im.size, im.nseg);
	for (i = 0; i < im.nseg; i++)
		printf("    %-6s %8lu bytes%s\n", im.seg[i].foff < 0 ? "zero" : "file", im.seg[i].len,
		       im.seg[i].foff < 0 ? "" : "");
	while ((n = img_read(&im, pos, b, (long)sizeof b)) > 0) { s = cksum_add(s, b, n); pos += (unsigned long)n; }
	printf("  checksum %08lx\n", s);
	img_close(&im);
	return 0;
}

static void dl_send(const unsigned char *dst, const unsigned char *m, unsigned n)
{
	mop_send(0x6001, dst, m, n);
}

static int cmd_loadtest(const char *swid)
{
	static const unsigned char dl_mcast[6] = { 0xab, 0x00, 0x00, 0x01, 0x00, 0x00 };
	unsigned char rpr[64], rml[8], src[6], server[6], *p;
	unsigned type, n, sl = (unsigned)strlen(swid), k = 2, expect = 0;
	unsigned long bytes = 0, s = 0, first = 0, xfer = 0;
	long t0, dl;
	int blocks = 0, have = 0, done = 0, tries;

	if (sl > 16) { fprintf(stderr, "dnmop: software id too long\n"); return 2; }
	rpr[k++] = 8;                               /* REQUEST PROGRAM */
	rpr[k++] = 77;                              /* device WD8 */
	rpr[k++] = 4;                               /* format version */
	rpr[k++] = 2;                               /* program type: operating system */
	rpr[k++] = (unsigned char)sl; memcpy(rpr + k, swid, sl); k += sl;
	rpr[k++] = 0;                               /* processor: system */
	rpr[k++] = 0x91; rpr[k++] = 0x01; rpr[k++] = 2; rpr[k++] = 0xd4; rpr[k++] = 0x05;   /* 401: 1492 */
	rpr[0] = (unsigned char)((k - 2) & 0xff); rpr[1] = 0;

	t0 = now_ms();
	for (tries = 0; tries < 3 && !have; tries++) {
		dl_send(dl_mcast, rpr, k);
		dl = now_ms() + 3000;
		while (!have && mop_recv(dl, &type, src, &p, &n))
			if (type == 0x6001 && n >= 3 && p[2] == 3) { memcpy(server, src, 6); have = 1; }
	}
	if (!have) { printf("no load server volunteered for %s\n", swid); return 1; }
	printf("volunteer: %s %s\n", fmac(server), st_name(server));
	dl_send(server, rpr, k);
	dl = now_ms() + 10000;
	while (!done && mop_recv(dl, &type, src, &p, &n)) {
		unsigned num;
		if (type != 0x6001 || memcmp(src, server, 6) || n < 4) continue;
		num = p[3];
		if (p[2] == 2 && n >= 8) {              /* MEMORY LOAD */
			unsigned mlen = p[0] | (p[1] << 8);
			unsigned long la = (unsigned long)p[4] | ((unsigned long)p[5] << 8) |
			                   ((unsigned long)p[6] << 16) | ((unsigned long)p[7] << 24);
			long dlen = (long)mlen - 6;
			if (dlen < 0 || (unsigned long)dlen + 8 > n) continue;
			if (num == expect) {
				if (!blocks) first = la;
				s = cksum_add(s, p + 8, dlen);
				bytes += (unsigned long)dlen;
				blocks++;
				expect = (expect + 1) & 0xff;
			}
			rml[0] = 3; rml[1] = 0; rml[2] = 10; rml[3] = (unsigned char)expect; rml[4] = 0;
			dl_send(server, rml, 5);
			dl = now_ms() + 10000;
		} else if (p[2] == 20 && num == expect) {   /* PARAMETER LOAD + transfer */
			unsigned mlen = p[0] | (p[1] << 8), i = 4;
			while (i < mlen + 2 && p[i] != 0) i += 2 + p[i + 1];
			if (i + 5 <= n) xfer = (unsigned long)p[i + 1] | ((unsigned long)p[i + 2] << 8) |
			                     ((unsigned long)p[i + 3] << 16) | ((unsigned long)p[i + 4] << 24);
			rml[0] = 3; rml[1] = 0; rml[2] = 10; rml[3] = (unsigned char)((expect + 1) & 0xff); rml[4] = 0;
			dl_send(server, rml, 5);
			done = 1;
		}
	}
	if (!done) { printf("load stopped after %d blocks, %lu bytes\n", blocks, bytes); return 1; }
	printf("loaded %s: %d blocks, %lu bytes, load address %08lx, transfer address %08lx\n",
	       swid, blocks, bytes, first, xfer);
	printf("  checksum %08lx, %ld ms\n", s, now_ms() - t0);
	return 0;
}

int main(int argc, char **argv)
{
	unsigned char mac[6];
	if (argc < 2) goto usage;
	if (!strcmp(argv[1], "image") && argc > 2) return cmd_image(argv[2]);
	if (ipc_open()) return 1;
	if (!strcmp(argv[1], "loadtest") && argc > 2) return cmd_loadtest(argv[2]);
	if (!strcmp(argv[1], "list"))
		return cmd_list(argc > 2 ? atoi(argv[2]) : 8);
	if (argc < 3) goto usage;
	st_load();
	if (parse_target(argv[2], mac)) { fprintf(stderr, "dnmop: unknown target %s\n", argv[2]); return 1; }
	if (!strcmp(argv[1], "id")) return cmd_id(mac);
	if (!strcmp(argv[1], "counters")) return cmd_counters(mac);
	if (!strcmp(argv[1], "loop")) return cmd_loop(mac, argc > 3 ? atoi(argv[3]) : 5);
usage:
	fprintf(stderr, "usage: dnmop id|counters TARGET | loop TARGET [n] | list [seconds]\n"
	                "       dnmop image FILE | loadtest SWID\n"
	                "  TARGET: node name, area.node, or MAC 08-00-2B-xx-xx-xx\n");
	return 2;
}
