/*
 * mopimg.c - boot images for MOP downline load.
 *
 * Image layouts follow NetBSD mopd common/file.c and mopdef.h
 * (Copyright (c) 1993-95 Mats O Jansson, BSD licence): the VMS image header
 * (IHD/ISD/IHA offsets, RSX L_B* offsets), a.out with the NetBSD machine
 * ids and cluster fill, ELF32 program headers. Rewritten for SINIX: every
 * image becomes a list of segments (file range or zero fill), so any block
 * can be produced again from its logical position - a repeated REQUEST
 * MEMORY LOAD gets exactly the same block. Like mopd, a MOP image is sent
 * from byte 512 (after the first header block) to the end of the file.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "mopimg.h"

/* VMS image header (mopdef.h) */
#define IHD_W_SIZE       0
#define IHD_W_ACTIVOFF   2
#define IHD_B_HDRBLKCNT  16
#define IHD_W_ALIAS      510
#define ISD_W_PAGCNT     2
#define ISD_V_VPN        4
#define ISD_M_VPN        0x1fffffUL
#define IHA_L_TFRADR1    0
#define EISD_L_SECSIZE   12
#define EIHD_L_ISDOFF    12
#define L_BSA            0x08
#define L_BLDZ           0x0e
#define L_BXFR           0xe8

static unsigned long le16(const unsigned char *p) { return (unsigned long)p[0] | ((unsigned long)p[1] << 8); }
static unsigned long le32(const unsigned char *p) { return le16(p) | (le16(p + 2) << 16); }
static unsigned long be16(const unsigned char *p) { return ((unsigned long)p[0] << 8) | p[1]; }
static unsigned long be32(const unsigned char *p) { return (be16(p) << 16) | be16(p + 2); }

static void seg(struct mopimg *im, long foff, unsigned long len)
{
	if (!len || im->nseg >= IMG_MAXSEG) return;
	im->seg[im->nseg].foff = foff;
	im->seg[im->nseg].len = len;
	im->nseg++;
	im->size += len;
}

static int rd(int fd, long off, unsigned char *b, long n)
{
	return lseek(fd, off, SEEK_SET) == off && read(fd, b, (unsigned)n) == n ? 0 : -1;
}

/* ---- ELF32 ---- */
static int try_elf(struct mopimg *im, const unsigned char *h, long fsize)
{
	unsigned long (*g16)(const unsigned char *), (*g32)(const unsigned char *);
	unsigned long phoff, phentsize, phnum, mach, i;
	unsigned long prev_end = 0;
	int first = 1;

	if (h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F') return 1;
	if (h[4] != 1) return -1;                       /* ELFCLASS32 only */
	if (h[5] == 1) { g16 = le16; g32 = le32; }
	else if (h[5] == 2) { g16 = be16; g32 = be32; }
	else return -1;
	mach = g16(h + 18);
	im->xferaddr = g32(h + 24);
	phoff = g32(h + 28);
	phentsize = g16(h + 42);
	phnum = g16(h + 44);
	if (phentsize < 32 || phnum == 0 || phnum > 32) return -1;
	im->loadaddr = 0;                               /* as mopd: relocates itself */
	for (i = 0; i < phnum; i++) {
		unsigned char p[32];
		unsigned long type, off, vaddr, filesz, memsz;
		if (rd(im->fd, (long)(phoff + i * phentsize), p, 32)) return -1;
		type = g32(p); off = g32(p + 4); vaddr = g32(p + 8);
		filesz = g32(p + 16); memsz = g32(p + 20);
		if (type != 1) continue;                    /* PT_LOAD only */
		if ((long)(off + filesz) > fsize) return -1;
		if (!first && vaddr > prev_end) seg(im, -1L, vaddr - prev_end);   /* gap */
		seg(im, (long)off, filesz);
		if (memsz > filesz) seg(im, -1L, memsz - filesz);
		prev_end = vaddr + memsz;
		first = 0;
	}
	if (first) return -1;
	sprintf(im->kind, "ELF32 %s", mach == 75 ? "VAX" : mach == 8 ? "MIPS" : mach == 3 ? "i386" : "machine");
	im->format = IMG_ELF;
	return 0;
}

/* ---- a.out (NetBSD machine ids) ---- */
static int try_aout(struct mopimg *im, const unsigned char *h, long fsize)
{
	unsigned long w, mid, magic, text, data, bss, cl, fill;
	unsigned long (*g32)(const unsigned char *) = le32;
	const char *name;
	int k;

	for (k = 0; k < 2; k++) {
		w = k == 0 ? be32(h) : le32(h);             /* a_midmag, network order first */
		mid = (w >> 16) & 0x3ff;
		magic = w & 0xffff;
		if ((magic == 0407 || magic == 0410 || magic == 0413 || magic == 0314) &&
		    mid >= 134 && mid <= 150) break;
	}
	if (k == 2) return 1;
	switch (mid) {
	case 134: name = "i386"; cl = 4096; break;
	case 137: name = "pc532"; cl = 4096; break;
	case 139: name = "pmax"; cl = 4096; break;
	case 140: name = "vax 1k"; cl = 1024; break;
	case 141: name = "alpha"; cl = 8192; break;
	case 143: name = "arm32"; cl = 4096; break;
	case 150: name = "vax"; cl = 4096; break;
	case 135: name = "m68k"; cl = 8192; g32 = be32; break;
	case 136: name = "m68k 4k"; cl = 4096; g32 = be32; break;
	case 138: name = "sparc"; cl = 8192; g32 = be32; break;
	case 142: name = "mips"; cl = 4096; g32 = be32; break;
	default: return 1;
	}
	text = g32(h + 4); data = g32(h + 8); bss = g32(h + 12);
	im->xferaddr = g32(h + 20);
	im->loadaddr = 0;
	if ((long)(32 + text + data) > fsize) return -1;
	seg(im, 32L, text);                             /* as mopd: right after the header */
	if (magic == 0413 || magic == 0410) {
		fill = (cl - (text & (cl - 1))) & (cl - 1); seg(im, -1L, fill);
		seg(im, (long)(32 + text), data);
		fill = (cl - (data & (cl - 1))) & (cl - 1); seg(im, -1L, fill);
		seg(im, -1L, bss);
		fill = (cl - (bss & (cl - 1))) & (cl - 1); seg(im, -1L, fill);
	} else {
		seg(im, (long)(32 + text), data);
		seg(im, -1L, bss);
		fill = (cl - ((text + data + bss) & (cl - 1))) & (cl - 1); seg(im, -1L, fill);
	}
	sprintf(im->kind, "a.out %s %s", name, magic == 0407 ? "OMAGIC" : magic == 0410 ? "NMAGIC" :
	        magic == 0413 ? "ZMAGIC" : "QMAGIC");
	im->format = IMG_AOUT;
	return 0;
}

/* ---- VMS / MOP image ---- */
static int try_mop(struct mopimg *im, const unsigned char *h, long fsize)
{
	int type = (int)(short)le16(h + IHD_W_ALIAS);
	unsigned long isd, iha;

	if (fsize < 512) return 1;
	switch (type) {
	case -1:                                        /* VAX native */
	case 4:                                         /* PMAX */
		isd = le16(h + IHD_W_SIZE);
		iha = le16(h + IHD_W_ACTIVOFF);
		if (isd + 8 > 512 || iha + 4 > 512) return -1;
		im->loadaddr = (le16(h + isd + ISD_V_VPN) & (type == -1 ? ISD_M_VPN : 0xffffUL)) * 512;
		im->xferaddr = le32(h + iha + IHA_L_TFRADR1) & (type == -1 ? 0x7fffffffUL : 0xffffffffUL);
		strcpy(im->kind, type == -1 ? "MOP VAX native" : "MOP PMAX");
		break;
	case 0:                                         /* RSX / DECserver */
		im->loadaddr = le16(h + L_BSA);
		im->xferaddr = le16(h + L_BXFR);
		strcpy(im->kind, "MOP RSX (TKB)");
		break;
	case 5:                                         /* Alpha */
		im->loadaddr = 0;
		im->xferaddr = 0;
		strcpy(im->kind, "MOP Alpha");
		break;
	default:
		return 1;
	}
	seg(im, 512L, (unsigned long)(fsize - 512));
	im->format = IMG_MOP;
	return 0;
}

int img_open(const char *path, int allowed, struct mopimg *im, char *why, int whylen)
{
	unsigned char h[512];
	long fsize;
	int r;

	memset(im, 0, sizeof *im);
	if ((im->fd = open(path, O_RDONLY)) < 0) { strncpy(why, "cannot open", whylen); return -1; }
	fsize = lseek(im->fd, 0L, SEEK_END);
	memset(h, 0, sizeof h);
	if (fsize < 64 || rd(im->fd, 0L, h, fsize < 512 ? fsize : 512)) {
		strncpy(why, "too short", whylen); img_close(im); return -1;
	}
	if ((r = try_elf(im, h, fsize)) == 1 && (r = try_aout(im, h, fsize)) == 1)
		r = try_mop(im, h, fsize);
	if (r) {
		strncpy(why, r == 1 ? "unknown image format" : "damaged image header", whylen);
		img_close(im);
		return -1;
	}
	if (!(im->format & allowed)) {
		sprintf(why, "%.30s: format not enabled", im->kind);
		img_close(im);
		return -1;
	}
	return 0;
}

long img_read(struct mopimg *im, unsigned long pos, unsigned char *buf, long n)
{
	long got = 0;
	int i;
	unsigned long base = 0;

	for (i = 0; i < im->nseg && got < n; i++) {
		unsigned long end = base + im->seg[i].len;
		if (pos < end) {
			unsigned long off = pos - base, take = end - pos;
			if (take > (unsigned long)(n - got)) take = (unsigned long)(n - got);
			if (im->seg[i].foff < 0)
				memset(buf + got, 0, take);
			else if (rd(im->fd, im->seg[i].foff + (long)off, buf + got, (long)take))
				return -1;
			got += (long)take;
			pos += take;
		}
		base = end;
	}
	return got;
}

void img_close(struct mopimg *im)
{
	if (im->fd >= 0) close(im->fd);
	im->fd = -1;
}

int img_formats(const char *s)
{
	int m = 0;
	char w[16];
	while (*s) {
		int n = 0;
		while (*s == ',' || *s == ' ') s++;
		while (*s && *s != ',' && *s != ' ' && n < 15) w[n++] = *s++;
		w[n] = 0;
		if (!n) break;
		if (!strcmp(w, "mop")) m |= IMG_MOP;
		else if (!strcmp(w, "aout")) m |= IMG_AOUT;
		else if (!strcmp(w, "elf")) m |= IMG_ELF;
		else if (!strcmp(w, "all")) m |= IMG_ALL;
		else return -1;
	}
	return m;
}
