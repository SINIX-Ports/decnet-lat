/*
 * mop.c - DEC MOP (Maintenance Operation Protocol) in dnhost, as an
 * Ethernet station of its own:
 *
 *   Remote console 0x6002: REQUEST ID -> SYSTEM ID (also to the console
 *     multicast AB-00-00-02-00-00), periodic SYSTEM ID to that multicast
 *     every 8-12 minutes, REQUEST COUNTERS -> COUNTERS.
 *   Loopback 0x9000: FORWARD DATA is forwarded (to our MAC or as a loop
 *     assistant via CF-00-00-00-00-00), so NCP LOOP CIRCUIT works.
 *
 * Load/dump (0x6001) and console carrier are not offered. Local clients
 * (dnmop) see SYSTEM ID / COUNTERS / loopback frames through dnapi and may
 * send only REQUEST ID, REQUEST COUNTERS and loopback frames (mop_client_send).
 *
 * Formats per the MOP functional specification V3 and NetBSD mopd
 * (common/mopdef.h, nmadef.h); device code by driver: wd = 77 "WD8003 Family",
 * pnet = 43 DEPCA (LANCE as well), any other card sends none.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dnenv.h"
#include "mop.h"
#include "dnapi.h"
#include "mopload.h"

#define CODE_RID  5
#define CODE_SID  7
#define CODE_RQC  9
#define CODE_CNT  11
#define LOOP_REPLY   1
#define LOOP_FORWARD 2

#define DEV_DEPCA 43                    /* LANCE PC adapter: nearest for pnet */
#define DEV_WD8   77
#define SYSID_MIN 480                   /* seconds, 8 .. 12 minutes */
#define SYSID_RND 240

static const unsigned char rc_mcast[6] = { 0xab, 0x00, 0x00, 0x02, 0x00, 0x00 };
static const unsigned char lp_mcast[6] = { 0xcf, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char dl_mcast[6] = { 0xab, 0x00, 0x00, 0x01, 0x00, 0x00 };
static int g_verbose, g_up;
static time_t next_sysid;

static void put16(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v & 0xff); p[1] = (unsigned char)(v >> 8); }
static void put32(unsigned char *p, unsigned long v)
{
	p[0] = (unsigned char)(v & 0xff); p[1] = (unsigned char)((v >> 8) & 0xff);
	p[2] = (unsigned char)((v >> 16) & 0xff); p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* info field: type(2) length(1) value */
static unsigned info(unsigned char *p, unsigned type, const unsigned char *v, unsigned n)
{
	put16(p, type);
	p[2] = (unsigned char)n;
	memcpy(p + 3, v, n);
	return 3 + n;
}

static int g_dev;                       /* device code, 0 = unknown card */

static void send_sysid(const unsigned char *dst, unsigned receipt)
{
	static const char sw[] = "SINIX DECnetLAT";
	unsigned char m[128], v[20], mac[6];
	unsigned n = 2;

	m[n++] = CODE_SID;
	m[n++] = 0;                             /* reserved */
	put16(m + n, receipt); n += 2;
	v[0] = 3; v[1] = 0; v[2] = 0;
	n += info(m + n, 1, v, 3);              /* maintenance version 3.0.0 */
	v[0] = 0x41; v[1] = 0;                  /* functions: loop, data link counters */
	n += info(m + n, 2, v, 2);
	dnenv_mac(mac);
	n += info(m + n, 7, mac, 6);            /* hardware address */
	if (g_dev) {
		v[0] = (unsigned char)g_dev;
		n += info(m + n, 100, v, 1);    /* communication device */
	}
	v[0] = (unsigned char)(sizeof sw - 1);
	memcpy(v + 1, sw, sizeof sw - 1);
	n += info(m + n, 200, v, sizeof sw);    /* software id */
	v[0] = 1;
	n += info(m + n, 400, v, 1);            /* data link type Ethernet */
	put16(v, 1498);
	n += info(m + n, 401, v, 2);            /* data link buffer size */
	put16(m, n - 2);                        /* MOP length */
	dnenv_send(0x6002, dst, m, n);
}

static void send_counters(const unsigned char *dst, unsigned receipt)
{
	struct dnenv_counters c;
	unsigned char m[80];
	unsigned n = 2;
	long secs;

	dnenv_get_counters(&c);
	secs = (long)time((time_t *)0) - c.since;
	m[n++] = CODE_CNT;
	put16(m + n, receipt); n += 2;
	put16(m + n, secs > 65535L ? 65535U : (unsigned)secs); n += 2;
	put32(m + n, c.rx_bytes); n += 4;
	put32(m + n, c.tx_bytes); n += 4;
	put32(m + n, c.rx_frames); n += 4;
	put32(m + n, c.tx_frames); n += 4;
	put32(m + n, c.mc_bytes); n += 4;
	put32(m + n, c.mc_frames); n += 4;
	memset(m + n, 0, 12 + 16); n += 12 + 16;   /* deferred/collisions, failures ... */
	put16(m, n - 2);
	dnenv_send(0x6002, dst, m, n);
}

static int for_us(const unsigned char *dst, const unsigned char *mc)
{
	unsigned char mac[6];
	dnenv_mac(mac);
	return !memcmp(dst, mac, 6) || !memcmp(dst, mc, 6);
}

static void rc_input(const unsigned char *src, const unsigned char *dst,
                     const unsigned char *p, unsigned len)
{
	unsigned mlen;
	if (len < 3) return;
	mlen = p[0] | (p[1] << 8);
	if (mlen + 2 > len || mlen < 1) return;
	switch (p[2]) {
	case CODE_RID:
		if (mlen >= 4 && for_us(dst, rc_mcast)) {
			if (g_verbose > 1)
				fprintf(stderr, "mop: request id from %02x-%02x-%02x-%02x-%02x-%02x\n",
				        src[0], src[1], src[2], src[3], src[4], src[5]);
			send_sysid(src, p[4] | (p[5] << 8));
		}
		break;
	case CODE_RQC:
		if (mlen >= 3 && for_us(dst, rc_mcast))
			send_counters(src, p[3] | (p[4] << 8));
		break;
	case CODE_SID:
	case CODE_CNT:
		dnapi_mop(0x6002, src, dst, p, len);    /* for dnmop */
		break;
	}
}

static void lp_input(const unsigned char *src, const unsigned char *dst,
                     const unsigned char *p, unsigned len)
{
	unsigned skip, off, f;
	unsigned char fb[1600];

	if (len < 4) return;
	skip = p[0] | (p[1] << 8);
	off = 2 + skip;
	if (off + 2 > len) return;
	f = p[off] | (p[off + 1] << 8);
	if (f == LOOP_FORWARD) {
		if (off + 8 > len || !for_us(dst, lp_mcast)) return;
		if (p[off + 2] & 1) return;             /* never forward to a multicast */
		memcpy(fb, p, len);
		put16(fb, skip + 8);
		if (g_verbose > 1)
			fprintf(stderr, "mop: loop forward to %02x-%02x-%02x-%02x-%02x-%02x\n",
			        p[off + 2], p[off + 3], p[off + 4], p[off + 5], p[off + 6], p[off + 7]);
		dnenv_send(0x9000, p + off + 2, fb, len);
	} else if (f == LOOP_REPLY)
		dnapi_mop(0x9000, src, dst, p, len);    /* reply for dnmop */
}

/* load/dump 6001: requests go to the load server (if on); what a server
   sends to us (volunteer, memory load, parameter load) goes to dnmop */
static void dl_input(const unsigned char *src, const unsigned char *dst,
                     const unsigned char *p, unsigned len)
{
	if (len < 3) return;
	switch (p[2]) {
	case 8: case 10:                            /* REQUEST PROGRAM / MEMORY LOAD */
		mopload_input(src, dst, p, len);
		break;
	case 0: case 2: case 3: case 20:            /* MLT, MLD, ASV, PLT */
		dnapi_mop(0x6001, src, dst, p, len);
		break;
	}
}

int mop_client_send(unsigned type, const unsigned char *dst, const unsigned char *p, unsigned len)
{
	if (!g_up) return -1;
	if (type == 0x6002) {
		/* only REQUEST ID / REQUEST COUNTERS: no boot, no console */
		if (len < 3 || (p[2] != CODE_RID && p[2] != CODE_RQC)) return -1;
	} else if (type == 0x6001) {
		/* only REQUEST PROGRAM / REQUEST MEMORY LOAD (dnmop loadtest) */
		if (len < 3 || (p[2] != 8 && p[2] != 10)) return -1;
	} else if (type == 0x9000) {
		/* a forward address 00-00-00-00-00-00 means "back to this station" */
		static const unsigned char zero[6] = { 0, 0, 0, 0, 0, 0 };
		unsigned char fb[1600];
		unsigned off;
		if (len < 4 || len > sizeof fb) return -1;
		memcpy(fb, p, len);
		off = 2 + (fb[0] | (fb[1] << 8));
		while (off + 8 <= len && fb[off] == LOOP_FORWARD && fb[off + 1] == 0) {
			if (!memcmp(fb + off + 2, zero, 6)) dnenv_mac(fb + off + 2);
			off += 8;
		}
		dnenv_send(type, dst, fb, len);
		return 0;
	} else
		return -1;
	dnenv_send(type, dst, p, len);
	return 0;
}

int mop_init(const char *ifname, int verbose)
{
	const char *b = ifname ? ifname : "wd0", *s;

	if ((s = strrchr(b, '/')) != 0) b = s + 1;
	g_dev = !strncmp(b, "wd", 2) ? DEV_WD8 : !strncmp(b, "pnet", 4) ? DEV_DEPCA : 0;
	g_verbose = verbose;
	if (dnenv_bind_extra(0x6002, rc_mcast, rc_input) < 0) {
		fprintf(stderr, "mop: cannot bind ethertype 6002\n");
		return -1;
	}
	if (dnenv_bind_extra(0x9000, lp_mcast, lp_input) < 0)
		fprintf(stderr, "mop: cannot bind ethertype 9000 - no loopback\n");
	if (dnenv_bind_extra(0x6001, dl_mcast, dl_input) < 0)
		fprintf(stderr, "mop: cannot bind ethertype 6001 - no downline load\n");
	g_up = 1;
	srand((unsigned)(time((time_t *)0) ^ getpid()));
	next_sysid = time((time_t *)0) + 5;
	fprintf(stderr, "mop: remote console id/counters (6002) and loopback (9000), device %d\n", g_dev);
	return 0;
}

void mop_poll(void)
{
	time_t now;
	if (!g_up) return;
	now = time((time_t *)0);
	if (now >= next_sysid) {
		send_sysid(rc_mcast, 0);
		next_sysid = now + SYSID_MIN + rand() % SYSID_RND;
	}
}
