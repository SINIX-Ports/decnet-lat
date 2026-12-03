/*
 * mopload.h - MOP downline load server in dnhost.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MOPLOAD_H
#define MOPLOAD_H

/* dir = image directory; formats "mop,aout,elf" (NULL/"" = all); stations
   = comma separated MACs allowed to load (NULL/"" = all); volunteer = 1:
   answer the load multicast, 0: direct requests only. 0 = ok */
int  mopload_init(const char *dir, const char *formats, const char *stations, int volunteer,
                  const char *nodename, int verbose);
void mopload_input(const unsigned char *src, const unsigned char *dst,
                   const unsigned char *p, unsigned len);   /* a 6001 frame */
void mopload_poll(void);

#endif
