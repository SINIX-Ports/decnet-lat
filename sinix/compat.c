/*
 * compat.c - vsnprintf()/snprintf() for old SVR4/SINIX libc that has only
 * vsprintf(). Formats into a scratch buffer, copies at most n-1 bytes to the
 * caller and NUL-terminates; returns the full length (C99 semantics).
 * Adequate for lat.c's short format strings. Single-threaded use only.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stddef.h>

static char scratch[8192];

int vsnprintf(char *buf, size_t n, const char *fmt, va_list ap)
{
    int len;
    size_t c;

    len = vsprintf(scratch, fmt, ap);
    if (n > 0) {
        if (len >= 0 && (size_t)len < n)
            c = (size_t)len;
        else
            c = n - 1;
        memcpy(buf, scratch, c);
        buf[c] = '\0';
    }
    return len;
}

int snprintf(char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    int r;

    va_start(ap, fmt);
    r = vsnprintf(buf, n, fmt, ap);
    va_end(ap);
    return r;
}
