/*
 * dlprim.h - the primitive at the start of a DLPI message.
 *
 * Use the field's own type, not ulong: in 64-bit programs (Reliant UNIX,
 * cc -Klp64) ulong has 8 bytes, dl_primitive still 4.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DLPRIM_H
#define DLPRIM_H

#define DL_PRIM(b)  ((ulong)((dl_unitdata_ind_t *)(b))->dl_primitive)
#define DL_PRIMLEN  ((int)sizeof(((dl_unitdata_ind_t *)0)->dl_primitive))

#endif
