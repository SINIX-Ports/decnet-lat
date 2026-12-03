/*
 * mopimg.h - boot images for MOP downline load: VMS/MOP images (VAX native,
 * RSX/DECserver, PMAX, Alpha), a.out and ELF32, seen as one logical byte
 * stream of file-backed and zero-filled segments.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MOPIMG_H
#define MOPIMG_H

#define IMG_MOP   1                     /* format flags (mopload_formats) */
#define IMG_AOUT  2
#define IMG_ELF   4
#define IMG_ALL   7

#define IMG_MAXSEG 16

struct mopimg {
	int fd;
	int format;                         /* IMG_MOP / IMG_AOUT / IMG_ELF */
	char kind[48];                      /* "MOP VAX native", "ELF32 VAX", ... */
	unsigned long loadaddr, xferaddr, size;
	int nseg;
	struct { long foff; unsigned long len; } seg[IMG_MAXSEG];   /* foff -1 = zeros */
};

/* open and parse path, allowed = IMG_... mask; 0 = ok, -1 = error with
   why filled ("unknown format", "a.out not enabled", ...) */
int  img_open(const char *path, int allowed, struct mopimg *im, char *why, int whylen);
/* up to n bytes of the logical image at pos; 0 = end, -1 = read error */
long img_read(struct mopimg *im, unsigned long pos, unsigned char *buf, long n);
void img_close(struct mopimg *im);
/* "mop,aout,elf" -> mask; -1 on an unknown word */
int  img_formats(const char *s);

#endif
