/*
 * srcprobe - can a card work with a second MAC address? (DLPI probe)
 *
 *   srcprobe tx IFACE DSTMAC [n]        send n test frames (default 5) in each
 *                                       of the two DLPI ways and show the
 *                                       station MAC; the receiver sees which
 *                                       source address really went out
 *   srcprobe rx IFACE SECS [-a MAC] [-p]
 *                                       list test frames; -a adds MAC with
 *                                       DL_ENABMULTI (a unicast address:
 *                                       does driver/chip accept it?),
 *                                       -p DL_PROMISC_PHYS
 *
 * Ethertype 0x88B5 (IEEE: local experiments), so nobody else reacts. It
 * never changes the station MAC. Development tool, not in the package.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <stropts.h>
#include <sys/types.h>
#include <sys/dlpi.h>
#include "dlprim.h"

#define TYPE 0x88B5
#define TAG  "SRCPROBE"

static int fd;
static char cbuf[512];
static unsigned char dbuf[1600];

static void pmac(const unsigned char *m)
{
	printf("%02x-%02x-%02x-%02x-%02x-%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int amac(const char *s, unsigned char *m)
{
	unsigned v[6];
	int i;
	if (sscanf(s, "%x-%x-%x-%x-%x-%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6 &&
	    sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
		return -1;
	for (i = 0; i < 6; i++) m[i] = (unsigned char)v[i];
	return 0;
}

/* send a request, wait for the answer (want = its primitive); 0 = ok */
static int req(void *p, int len, int pri, ulong want, const char *what)
{
	struct strbuf c;
	struct pollfd pf;
	int fl, i;

	c.len = len; c.buf = (char *)p; c.maxlen = 0;
	if (putmsg(fd, &c, (struct strbuf *)0, pri ? RS_HIPRI : 0) < 0) { perror(what); return -1; }
	for (i = 0; i < 200; i++) {             /* data may arrive in between */
		struct strbuf d;
		pf.fd = fd; pf.events = POLLIN | POLLPRI; pf.revents = 0;
		if (poll(&pf, 1, 5000) <= 0) { printf("%s: no answer\n", what); return -1; }
		c.maxlen = sizeof cbuf; c.buf = cbuf; c.len = 0;
		d.maxlen = sizeof dbuf; d.buf = (char *)dbuf; d.len = 0;
		fl = 0;
		if (getmsg(fd, &c, &d, &fl) < 0) { perror(what); return -1; }
		if (c.len < DL_PRIMLEN) continue;
		if (((dl_error_ack_t *)cbuf)->dl_primitive == want) return 0;
		if (((dl_error_ack_t *)cbuf)->dl_primitive == DL_ERROR_ACK) {
			dl_error_ack_t *e = (dl_error_ack_t *)cbuf;
			printf("%s: refused, DLPI errno %lu, unix errno %lu\n", what,
			       (unsigned long)e->dl_errno, (unsigned long)e->dl_unix_errno);
			return -1;
		}
	}
	return -1;
}

static int setup(const char *ifn)
{
	char path[64];
	dl_bind_req_t b;
	dl_phys_addr_req_t p;

	sprintf(path, "/dev/dlpi/%.40s", ifn);
	if ((fd = open(path, O_RDWR)) < 0) { perror(path); return -1; }
	memset(&b, 0, sizeof b);
	b.dl_primitive = DL_BIND_REQ;
	b.dl_sap = TYPE;
	b.dl_service_mode = DL_CLDLS;
	if (req(&b, sizeof b, 0, DL_BIND_ACK, "bind")) return -1;
	p.dl_primitive = DL_PHYS_ADDR_REQ;
	p.dl_addr_type = DL_CURR_PHYS_ADDR;
	if (req(&p, sizeof p, 0, DL_PHYS_ADDR_ACK, "physical address")) return -1;
	printf("%s: station MAC ", ifn);
	pmac((unsigned char *)cbuf + ((dl_phys_addr_ack_t *)cbuf)->dl_addr_offset);
	printf("\n");
	return 0;
}

/* alen 8: MAC + type in the address (header built while sending);
   alen 6: MAC only (header prepared by the bind) */
static void tx(const unsigned char *dst, int alen, int n)
{
	char c[sizeof(dl_unitdata_req_t) + 8], text[60];
	dl_unitdata_req_t *u = (dl_unitdata_req_t *)c;
	struct strbuf cb, db;
	int i;

	for (i = 1; i <= n; i++) {
		memset(c, 0, sizeof c);
		memset(text, 0, sizeof text);
		u->dl_primitive = DL_UNITDATA_REQ;
		u->dl_dest_addr_length = alen;
		u->dl_dest_addr_offset = sizeof *u;
		memcpy(c + sizeof *u, dst, 6);
		c[sizeof *u + 6] = (char)(TYPE >> 8);
		c[sizeof *u + 7] = (char)(TYPE & 0xff);
		sprintf(text, "%s way %d no %d", TAG, alen, i);
		cb.len = (int)sizeof *u + alen; cb.buf = c; cb.maxlen = 0;
		db.len = 50; db.buf = text; db.maxlen = 0;
		if (putmsg(fd, &cb, &db, 0) < 0) { perror("send"); return; }
		sleep(1);
	}
	printf("sent %d frames, address length %d, to ", n, alen);
	pmac(dst);
	printf("\n");
}

static void rx(int secs)
{
	time_t end = time((time_t *)0) + secs;
	int n = 0, other = 0;

	while (time((time_t *)0) < end) {
		struct pollfd pf;
		struct strbuf c, d;
		int fl = 0;
		dl_unitdata_ind_t *u = (dl_unitdata_ind_t *)cbuf;

		pf.fd = fd; pf.events = POLLIN | POLLPRI; pf.revents = 0;
		if (poll(&pf, 1, 1000) <= 0) continue;
		c.maxlen = sizeof cbuf; c.buf = cbuf; c.len = 0;
		d.maxlen = sizeof dbuf - 1; d.buf = (char *)dbuf; d.len = 0;
		if (getmsg(fd, &c, &d, &fl) < 0) { perror("getmsg"); return; }
		if (d.len < 8) continue;
		dbuf[d.len] = 0;
		if (c.len >= (int)sizeof *u && u->dl_primitive == DL_UNITDATA_IND &&
		    !memcmp(dbuf, TAG, 8)) {
			n++;
			printf("  dst "); pmac((unsigned char *)cbuf + u->dl_dest_addr_offset);
			printf("  src "); pmac((unsigned char *)cbuf + u->dl_src_addr_offset);
			printf("  \"%.40s\"\n", (char *)dbuf);
		} else if (d.len > 22 && !memcmp(dbuf + 14, TAG, 8)) {  /* raw frame (wd) */
			n++;
			printf("  dst "); pmac(dbuf); printf("  src "); pmac(dbuf + 6);
			printf("  \"%.40s\" (raw)\n", (char *)dbuf + 14);
		} else
			other++;
		fflush(stdout);
	}
	printf("%d test frames, %d others in %d s\n", n, other, secs);
}

int main(int argc, char **argv)
{
	unsigned char m[6];
	int i;

	if (argc >= 4 && !strcmp(argv[1], "tx")) {
		int n = argc > 4 ? atoi(argv[4]) : 5;
		if (amac(argv[3], m) || setup(argv[2])) return 1;
		tx(m, 8, n);
		tx(m, 6, n);
		return 0;
	}
	if (argc >= 4 && !strcmp(argv[1], "rx")) {
		if (setup(argv[2])) return 1;
		for (i = 4; i < argc; i++) {
			if (!strcmp(argv[i], "-a") && i + 1 < argc) {
				char b[sizeof(dl_enabmulti_req_t) + 8];
				dl_enabmulti_req_t *e = (dl_enabmulti_req_t *)b;
				if (amac(argv[++i], m)) return 2;
				memset(b, 0, sizeof b);
				e->dl_primitive = DL_ENABMULTI_REQ;
				e->dl_addr_length = 6;
				e->dl_addr_offset = sizeof *e;
				memcpy(b + sizeof *e, m, 6);
				if (!req(b, (int)sizeof *e + 6, 0, DL_OK_ACK, "add address")) {
					printf("add address "); pmac(m); printf(": accepted\n");
				}
			} else if (!strcmp(argv[i], "-p")) {
				dl_promiscon_req_t p;
				p.dl_primitive = DL_PROMISCON_REQ;
				p.dl_level = DL_PROMISC_PHYS;
				if (!req(&p, sizeof p, 0, DL_OK_ACK, "promiscuous"))
					printf("promiscuous: on\n");
			}
		}
		fflush(stdout);
		rx(atoi(argv[3]));
		return 0;
	}
	fprintf(stderr, "usage: %s tx IFACE DSTMAC [n] | rx IFACE SECS [-a MAC] [-p]\n", argv[0]);
	return 2;
}
