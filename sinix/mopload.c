/*
 * mopload.c - MOP downline load server in dnhost (ethertype 6001), like
 * mopd: a station that boots sends REQUEST PROGRAM to the load multicast
 * AB-00-00-01-00-00 with a software id (e.g. WWENG2); if we have that image
 * (and the station is allowed) we answer ASSISTANCE VOLUNTEER; the station
 * then asks us directly and we send MEMORY LOAD blocks, each acknowledged by
 * REQUEST MEMORY LOAD with the next load number, and finally PARAMETER LOAD
 * WITH TRANSFER ADDRESS (host name, host address, host time).
 *
 * Images: <dir>/<SWID>.SYS (also .sys / lower case); without a software id
 * the station's MAC: <dir>/08002b123456.SYS (as mopd). Switches (dnhost):
 * formats (mop/aout/elf), station allow list, volunteer on multicast or
 * answer direct requests only. Answers only for images it has, so another
 * load host on the LAN (VMS, mopd) is not disturbed.
 *
 * Protocol per NetBSD mopd mopd/process.c (Copyright (c) 1993-95 Mats O
 * Jansson, BSD licence), rewritten: blocks come from the logical image
 * position (mopimg.c), so a repeated request resends the same block.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dnenv.h"
#include "mopimg.h"
#include "mopload.h"

#define CODE_MLT 0
#define CODE_ASV 3
#define CODE_MLD 2
#define CODE_RPR 8
#define CODE_RML 10
#define CODE_PLT 20

#define MAXLOAD   8
#define MAXSTA    32
#define LOAD_TMO  60                    /* seconds without a request */
#define MAX_BLOCK 1492

static const unsigned char dl_mcast[6] = { 0xab, 0x00, 0x00, 0x01, 0x00, 0x00 };

static struct load {
	int used;
	unsigned char mac[6];
	struct mopimg im;
	char name[40];
	unsigned count;                     /* load number of the block in flight */
	unsigned long pos, blen;            /* its logical position and length */
	int plt;                            /* the block in flight is the PLT */
	unsigned bsz;
	time_t t0, last;
} LD[MAXLOAD];

static char g_dir[256], g_node[8];
static int g_formats = IMG_ALL, g_volunteer = 1, g_verbose, g_up;
static unsigned char g_sta[MAXSTA][6];
static int g_nsta;

static const char *fmac(const unsigned char *m)
{
	static char b[2][20];
	static int k;
	k ^= 1;
	sprintf(b[k], "%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
	return b[k];
}

static void put16(unsigned char *p, unsigned long v) { p[0] = (unsigned char)(v & 0xff); p[1] = (unsigned char)((v >> 8) & 0xff); }
static void put32(unsigned char *p, unsigned long v) { put16(p, v & 0xffff); put16(p + 2, v >> 16); }

static int allowed(const unsigned char *mac)
{
	int i;
	if (!g_nsta) return 1;
	for (i = 0; i < g_nsta; i++) if (!memcmp(g_sta[i], mac, 6)) return 1;
	return 0;
}

/* software id -> image file; only harmless names */
static int find_image(const char *swid, const unsigned char *mac, struct mopimg *im, char *name,
                      char *why)
{
	static const char *ext[4] = { ".SYS", ".sys", ".SYS", ".sys" };
	char base[40], path[320];
	int i, k;

	if (swid[0]) {
		for (i = 0; swid[i]; i++) {
			int c = swid[i];
			if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			      c == '_' || c == '$' || c == '-' || (c == '.' && i > 0)))
				{ strcpy(why, "bad software id"); return -1; }
		}
		strncpy(base, swid, sizeof base - 1); base[sizeof base - 1] = 0;
	} else
		sprintf(base, "%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	strcpy(why, "no such image");
	for (k = 0; k < 4; k++) {
		char b[40];
		strcpy(b, base);
		for (i = 0; b[i]; i++) {                    /* 0,1: as given/upper; 2,3: lower */
			if (k < 2 && b[i] >= 'a' && b[i] <= 'z' && swid[0]) b[i] -= 32;
			if (k >= 2 && b[i] >= 'A' && b[i] <= 'Z') b[i] += 32;
		}
		sprintf(path, "%s/%s%s", g_dir, b, ext[k]);
		if (img_open(path, g_formats, im, why, 60) == 0) {
			sprintf(name, "%.30s%s", b, ext[k]);
			return 0;
		}
		if (strcmp(why, "cannot open")) return -1;  /* exists, but unusable */
		strcpy(why, "no such image");
	}
	return -1;
}

static void send_asv(const unsigned char *dst)
{
	unsigned char m[4];
	put16(m, 1);
	m[2] = CODE_ASV;
	dnenv_send(0x6001, dst, m, 3);
}

/* (re)send the block in flight: MEMORY LOAD or the final PLT */
static void send_block(struct load *L)
{
	unsigned char m[1600], mac[6];
	unsigned n = 2;
	time_t now = time((time_t *)0);
	struct tm *tm;

	if (!L->plt) {
		long r;
		m[n++] = CODE_MLD;
		m[n++] = (unsigned char)L->count;
		put32(m + n, L->im.loadaddr + L->pos); n += 4;
		r = img_read(&L->im, L->pos, m + n, (long)L->bsz);
		if (r < 0) {
			fprintf(stderr, "mopload: %s: read error in %s - load aborted\n", fmac(L->mac), L->name);
			img_close(&L->im);
			L->used = 0;
			return;
		}
		if (r == 0) {
			L->plt = 1;                         /* image done: parameters + transfer */
		} else {
			L->blen = (unsigned long)r;
			n += (unsigned)r;
			put16(m, n - 2);
			dnenv_send(0x6001, L->mac, m, n);
			return;
		}
	}
	n = 2;
	m[n++] = CODE_PLT;
	m[n++] = (unsigned char)L->count;
	if (g_node[0]) {                            /* host system name */
		m[n++] = 3; m[n++] = (unsigned char)strlen(g_node);
		memcpy(m + n, g_node, strlen(g_node)); n += (unsigned)strlen(g_node);
	}
	dnenv_mac(mac);
	m[n++] = 4; m[n++] = 6; memcpy(m + n, mac, 6); n += 6;     /* host address (as mopd) */
	tm = localtime(&now);
	m[n++] = 5; m[n++] = 10;                    /* host system time */
	m[n++] = (unsigned char)((tm->tm_year + 1900) / 100);
	m[n++] = (unsigned char)((tm->tm_year + 1900) % 100);
	m[n++] = (unsigned char)(tm->tm_mon + 1);
	m[n++] = (unsigned char)tm->tm_mday;
	m[n++] = (unsigned char)tm->tm_hour;
	m[n++] = (unsigned char)tm->tm_min;
	m[n++] = (unsigned char)tm->tm_sec;
	m[n++] = 0; m[n++] = 0; m[n++] = 0;
	m[n++] = 0;                                 /* end of parameters */
	put32(m + n, L->im.xferaddr); n += 4;
	put16(m, n - 2);
	dnenv_send(0x6001, L->mac, m, n);
}

static struct load *find_load(const unsigned char *mac)
{
	int i;
	for (i = 0; i < MAXLOAD; i++) if (LD[i].used && !memcmp(LD[i].mac, mac, 6)) return &LD[i];
	return 0;
}

static void request_program(const unsigned char *src, const unsigned char *dst,
                            const unsigned char *p, unsigned mlen)
{
	unsigned char mymac[6];
	char swid[40], name[40], why[64];
	struct mopimg im;
	struct load *L;
	unsigned i = 3, sl, bsz = 0;
	int k;

	/* code, device, format version, program type, swid, processor, info */
	if (mlen < 5) return;
	i = 2 + 1 + 1 + 1 + 1;
	sl = p[i++];
	swid[0] = 0;
	if (sl > 0 && sl < 0xfe) {                  /* fe/ff: maintenance / standard OS */
		if (sl > 32 || i + sl > mlen + 2) return;
		memcpy(swid, p + i, sl); swid[sl] = 0;
		i += sl;
	}
	i++;                                        /* processor */
	while (i + 3 <= mlen + 2) {                 /* info fields: data link buffer size */
		unsigned t = p[i] | (p[i + 1] << 8), l = p[i + 2];
		if (t == 401 && l >= 2 && i + 5 <= mlen + 2) bsz = p[i + 3] | (p[i + 4] << 8);
		i += 3 + l;
	}
	dnenv_mac(mymac);
	if (!allowed(src)) {
		if (g_verbose > 1)
			fprintf(stderr, "mopload: %s asks for %s - station not allowed\n", fmac(src), swid[0] ? swid : "(MAC image)");
		return;
	}
	if (!memcmp(dst, dl_mcast, 6)) {            /* "who has it?" */
		if (!g_volunteer) return;
		if (find_image(swid, src, &im, name, why) == 0) {
			img_close(&im);
			send_asv(src);
			fprintf(stderr, "mopload: %s asks for %s - volunteering (%s)\n", fmac(src),
			        swid[0] ? swid : "(MAC image)", name);
		} else if (g_verbose > 1)
			fprintf(stderr, "mopload: %s asks for %s - %s\n", fmac(src), swid[0] ? swid : "(MAC image)", why);
		return;
	}
	if (memcmp(dst, mymac, 6)) return;
	if ((L = find_load(src)) != 0) { img_close(&L->im); L->used = 0; }   /* restarted */
	for (k = 0; k < MAXLOAD && LD[k].used; k++) ;
	if (k == MAXLOAD) { fprintf(stderr, "mopload: %s: all %d load slots busy\n", fmac(src), MAXLOAD); return; }
	if (find_image(swid, src, &im, name, why)) {
		fprintf(stderr, "mopload: %s requests %s - %s\n", fmac(src), swid[0] ? swid : "(MAC image)", why);
		return;
	}
	L = &LD[k];
	memset(L, 0, sizeof *L);
	L->used = 1;
	memcpy(L->mac, src, 6);
	L->im = im;
	strcpy(L->name, name);
	if (bsz == 0 || bsz >= MAX_BLOCK) bsz = MAX_BLOCK;
	if (bsz == 1030) bsz = 1000;                /* VS/uVAX 2000 (mopd) */
	L->bsz = bsz;
	L->t0 = L->last = time((time_t *)0);
	fprintf(stderr, "mopload: %s loading %s (%s, %lu bytes, load %08lx, transfer %08lx, block %u)\n",
	        fmac(src), name, im.kind, im.size, im.loadaddr, im.xferaddr, bsz);
	send_block(L);
}

static void request_memory_load(const unsigned char *src, const unsigned char *p, unsigned mlen)
{
	struct load *L = find_load(src);
	unsigned num;
	if (!L || mlen < 2) return;
	num = p[3];
	L->last = time((time_t *)0);
	if (num == ((L->count + 1) & 0xff)) {       /* previous block arrived */
		if (L->plt) {
			fprintf(stderr, "mopload: %s load of %s completed (%lu bytes, %ld s)\n", fmac(src),
			        L->name, L->im.size, (long)(L->last - L->t0));
			img_close(&L->im);
			L->used = 0;
			return;
		}
		L->pos += L->blen;
		L->blen = 0;
		L->count = num;
	} else if (num != L->count)
		return;                                 /* stale */
	send_block(L);                              /* next one, or the same again */
}

void mopload_input(const unsigned char *src, const unsigned char *dst,
                   const unsigned char *p, unsigned len)
{
	unsigned mlen;
	if (!g_up || len < 3) return;
	mlen = p[0] | (p[1] << 8);
	if (mlen + 2 > len || mlen < 1) return;
	if (p[2] == CODE_RPR) request_program(src, dst, p, mlen);
	else if (p[2] == CODE_RML) {
		unsigned char mymac[6];
		dnenv_mac(mymac);
		if (!memcmp(dst, mymac, 6)) request_memory_load(src, p, mlen);
	}
}

void mopload_poll(void)
{
	int i;
	time_t now;
	if (!g_up) return;
	now = time((time_t *)0);
	for (i = 0; i < MAXLOAD; i++)
		if (LD[i].used && now - LD[i].last > LOAD_TMO) {
			fprintf(stderr, "mopload: %s: load of %s timed out\n", fmac(LD[i].mac), LD[i].name);
			img_close(&LD[i].im);
			LD[i].used = 0;
		}
}

int mopload_init(const char *dir, const char *formats, const char *stations, int volunteer,
                 const char *nodename, int verbose)
{
	const char *s;
	g_verbose = verbose;
	strncpy(g_dir, dir, sizeof g_dir - 1);
	if (formats && *formats && (g_formats = img_formats(formats)) <= 0) {
		fprintf(stderr, "mopload: bad formats \"%s\" (mop,aout,elf)\n", formats);
		return -1;
	}
	for (s = stations; s && *s && g_nsta < MAXSTA; ) {
		unsigned m[6];
		int i;
		while (*s == ',' || *s == ' ') s++;
		if (!*s) break;
		if (sscanf(s, "%x-%x-%x-%x-%x-%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6 &&
		    sscanf(s, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) {
			fprintf(stderr, "mopload: bad station address in \"%s\"\n", s);
			return -1;
		}
		for (i = 0; i < 6; i++) g_sta[g_nsta][i] = (unsigned char)m[i];
		g_nsta++;
		while (*s && *s != ',' && *s != ' ') s++;
	}
	g_volunteer = volunteer;
	if (nodename) { strncpy(g_node, nodename, 6); g_node[6] = 0; }
	g_up = 1;
	fprintf(stderr, "mopload: downline load from %s, formats%s%s%s, %s, %s\n", g_dir,
	        g_formats & IMG_MOP ? " mop" : "", g_formats & IMG_AOUT ? " aout" : "",
	        g_formats & IMG_ELF ? " elf" : "",
	        g_nsta ? "listed stations only" : "all stations",
	        g_volunteer ? "volunteers" : "direct requests only");
	return 0;
}
