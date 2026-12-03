/*
 * latcview.c - full-screen viewer for the LAT node cache (/var/decnet/
 * nodecache). Shows service / node / MAC / rating / age / ident in a
 * table; scroll with the cursor keys or W (up) / Y (down) / A (left) /
 * S (right); R reloads the file, Q quits. The key legend sits on the
 * bottom two lines.
 *
 * Terminal handling is done through TERMCAP: tgetent(getenv("TERM"))
 * then tgetstr/tgoto/tputs, so it adapts to whatever terminal the user
 * is on (console, vt100, xterm, ...). If TERM is unset or has no entry,
 * it falls back to plain ANSI/vt100 sequences. The cursor keys are taken
 * from the ku/kd/kl/kr capabilities, not hard-coded.
 *
 * Usage: latcview [-f cachefile]        (default /var/decnet/nodecache)
 * Build: cc -Isinix latcview.c latcache.c -o latcview -lcurses
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <poll.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "latcache.h"

/* termcap (provided by libcurses on SVR4); declare to avoid header clashes */
extern int   tgetent(char *bp, char *name);
extern char *tgetstr(char *id, char **area);
extern int   tgetnum(char *id);
extern int   tgetflag(char *id);
extern char *tgoto(char *cm, int col, int row);
extern int   tputs(char *str, int affcnt, int (*putfn)(int));

#define LINEW   160             /* formatted row width (upper bound) */
/* where to park the cursor before the position report: the largest real
   mode in this terminal fleet (97801: 80x24/25/33, 132x25). The terminal
   clamps to its CURRENT size, so this reads the actual geometry. Kept to
   sane in-range values on purpose - 999;999 confuses the 97801. */
#define PARK_R  33
#define PARK_C  132

enum { K_NONE = 0, K_UP, K_DOWN, K_LEFT, K_RIGHT, K_QUIT, K_RELOAD, K_BIGGER, K_SMALLER };

static struct termios saved_tio;
static int tio_raw;
static const char *g_file = "/var/decnet/nodecache";

static struct nc_entry ents[NC_MAX];
static char rows[NC_MAX][LINEW];
static int  nrows;
static int  maxlen;
static char header[LINEW];

/* resolved terminal capabilities */
static struct {
    char *cl, *cm, *ce, *so, *se, *md, *me, *vi, *ve;
    char *ku, *kd, *kl, *kr;
    char *u7;                   /* request cursor position (DSR) */
    int   li, co;
} T;
static int g_rows = 24, g_cols = 80;    /* measured terminal size */
static int g_has_dsr;                   /* terminal declares u7 (DSR) */
static int g_fixed;                     /* -g WxH given: size is pinned */
static int g_hs;                        /* terminal has a hardware status line */
static int g_probe;                     /* -p: allow the DSR size probe */

/* preset display geometries for the +/- keys (cols x rows), small to large */
static const struct { int c, r; } g_presets[] = {
    { 80, 24 }, { 80, 25 }, { 80, 33 }, { 132, 24 }, { 132, 25 }
};
#define NPRESETS ((int)(sizeof g_presets / sizeof g_presets[0]))
static int g_pidx;                      /* current preset index for +/- */
static char tcbuf[4096], tcarea[4096];

static int outc(int c) { return putchar(c); }
static void put_cap(char *s) { if (s) tputs(s, 1, outc); }

static void init_term(void)
{
    char *term = getenv("TERM");
    char *ap = tcarea;

    memset(&T, 0, sizeof T);
    if (term && *term && tgetent(tcbuf, term) == 1) {
        T.cl = tgetstr("cl", &ap); T.cm = tgetstr("cm", &ap);
        T.ce = tgetstr("ce", &ap);
        T.so = tgetstr("so", &ap); T.se = tgetstr("se", &ap);
        T.md = tgetstr("md", &ap); T.me = tgetstr("me", &ap);
        T.vi = tgetstr("vi", &ap); T.ve = tgetstr("ve", &ap);
        T.ku = tgetstr("ku", &ap); T.kd = tgetstr("kd", &ap);
        T.kl = tgetstr("kl", &ap); T.kr = tgetstr("kr", &ap);
        T.u7 = tgetstr("u7", &ap);
        T.li = tgetnum("li");      T.co = tgetnum("co");
        g_hs = tgetflag("hs");          /* hardware status line present */
    }
    g_has_dsr = (T.u7 != 0);            /* informational (shown by -d) */
    /* ANSI/vt100 fallbacks for anything the entry did not provide */
    if (!T.cm) T.cm = "\033[%i%d;%dH";
    if (!T.cl) T.cl = "\033[H\033[2J";
    if (!T.ce) T.ce = "\033[K";
    if (!T.so) T.so = "\033[7m";
    if (!T.se) T.se = "\033[0m";
    if (!T.md) T.md = "\033[1m";
    if (!T.me) T.me = "\033[0m";
    if (!T.vi) T.vi = "\033[?25l";
    if (!T.ve) T.ve = "\033[?25h";
    if (!T.ku) T.ku = "\033[A";
    if (!T.kd) T.kd = "\033[B";
    if (!T.kl) T.kl = "\033[D";
    if (!T.kr) T.kr = "\033[C";
    if (!T.u7) T.u7 = "\033[6n";        /* DSR, understood by vt100/97801/... */
    if (T.li <= 0) T.li = 24;
    if (T.co <= 0) T.co = 80;
}

/* usable rows: if the terminal has a hardware status line (hs) and the
   height is exactly terminfo-lines + 1 (e.g. 25 with lines#24 on the 97801),
   the bottom row IS that status line - leave it alone so cursor-addressing
   it does not flip the terminal into status-line mode (first-row scroll). */
static int scr_rows(void)
{
    int r = g_rows;
    if (g_hs && T.li > 0 && r == T.li + 1) r -= 1;
    return r;
}
static int scr_cols(void) { return g_cols; }
static void mv(int row, int col) { tputs(tgoto(T.cm, col, row), 1, outc); }

/* DECnet address from a DECnet-form MAC AA:00:04:00:LO:HI -> "area.node";
   anything else (Cisco etc.) is not a DECnet node -> "-" */
static void dec_addr(const unsigned char *m, char *out)
{
    if (m[0] == 0xaa && m[1] == 0x00 && m[2] == 0x04 && m[3] == 0x00) {
        unsigned addr = ((unsigned)m[5] << 8) | m[4];
        sprintf(out, "%u.%u", addr >> 10, addr & 0x3ff);
    } else {
        strcpy(out, "-");
    }
}

static void age_str(unsigned long secs, char *out)
{
    if (secs < 60)          sprintf(out, "%lus", secs);
    else if (secs < 3600)   sprintf(out, "%lum", secs / 60);
    else if (secs < 86400)  sprintf(out, "%luh", secs / 3600);
    else                    sprintf(out, "%lud", secs / 86400);
}

static int cmp_lastseen(const void *a, const void *b)
{
    const struct nc_entry *x = (const struct nc_entry *)a;
    const struct nc_entry *y = (const struct nc_entry *)b;
    if (x->last_seen < y->last_seen) return 1;      /* newest first */
    if (x->last_seen > y->last_seen) return -1;
    return 0;
}

/* licence-key experiment: show the licensee from /etc/default/decnetreg
   (written by DECnetREG; display only - the key is checked at pkgadd) */
#define REGFILE "/etc/default/decnetreg"
static char g_reg[48];
static void load_reg(void)
{
    FILE *f = fopen(REGFILE, "r");
    char line[128], *p, *q;
    g_reg[0] = 0;
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "LICENSEE=", 9)) continue;
        p = line + 9;
        if (*p == '"') p++;
        for (q = p; *q && *q != '"' && *q != '\n'; q++) ;
        *q = 0;
        strncpy(g_reg, p, sizeof g_reg - 1);
        g_reg[sizeof g_reg - 1] = 0;
    }
    fclose(f);
}

static int reload(void)
{
    unsigned long now = (unsigned long)time((time_t *)0);
    int i, n, len;

    load_reg();
    sprintf(header, "%-16.16s %-16.16s %-7.7s %-17.17s %4.4s %-7.7s %s",
            "SERVICE", "NODE", "DEC-ADR", "MAC", "RATE", "AGE", "IDENT");
    latcache_init(NC_MAX);
    n = latcache_load(g_file);

    nrows = latcache_count();
    for (i = 0; i < nrows; i++)
        ents[i] = *latcache_get(i);
    if (nrows > 1)
        qsort(ents, (size_t)nrows, sizeof ents[0], cmp_lastseen);

    maxlen = (int)strlen(header);
    for (i = 0; i < nrows; i++) {
        char macs[20], age[16], dec[12];
        unsigned long d = now >= ents[i].last_seen ? now - ents[i].last_seen : 0;
        latcache_fmt_mac(ents[i].mac, macs);
        dec_addr(ents[i].mac, dec);
        age_str(d, age);
        sprintf(rows[i], "%-16.16s %-16.16s %-7.7s %-17.17s %4d %-7.7s %.63s",
                ents[i].service, ents[i].node, dec, macs, ents[i].rating, age, ents[i].ident);
        len = (int)strlen(rows[i]);
        if (len > maxlen) maxlen = len;
    }
    return n;
}

/* print exactly w chars of s starting at column off (space padded) */
static void put_window(const char *s, int off, int w)
{
    int len = (int)strlen(s), i;
    for (i = 0; i < w; i++) {
        int c = off + i;
        putchar(c >= 0 && c < len ? s[c] : ' ');
    }
}

static void draw(int voff, int hoff)
{
    int R = scr_rows(), C = scr_cols();
    int datarows = R - 5;               /* title, blank, header, 2 footer lines */
    char top[LINEW];
    int shown, i;

    if (datarows < 1) datarows = 1;
    shown = nrows - voff;
    if (shown > datarows) shown = datarows;
    if (shown < 0) shown = 0;
    if (C > LINEW - 1) C = LINEW - 1;

    /* title (reverse) */
    mv(0, 0); put_cap(T.so);
    if (g_reg[0])
        sprintf(top, "LAT Node Cache  %.60s   %d Eintraege   reg. %s", g_file, nrows, g_reg);
    else
        sprintf(top, "LAT Node Cache  %.60s   %d Eintraege", g_file, nrows);
    put_window(top, 0, C); put_cap(T.se);

    /* blank separator line */
    mv(1, 0); put_window("", 0, C);

    /* column header (reverse video, clearly set off from the data rows) */
    mv(2, 0); put_cap(T.so);
    put_window(header, hoff, C); put_cap(T.se);

    /* data rows */
    for (i = 0; i < datarows; i++) {
        mv(3 + i, 0);
        if (i < shown) put_window(rows[voff + i], hoff, C);
        else put_window("", 0, C);
    }

    /* footer line 1: movement + size keys (bold) */
    mv(R - 2, 0); put_cap(T.md);
    put_window(" Cursor oder  W hoch  Y runter  A links  S rechts    +/- Groesse", 0, C);
    put_cap(T.me);

    /* footer line 2: reload/quit + position (reverse) */
    mv(R - 1, 0); put_cap(T.so);
    sprintf(top, " R Cache neu   Q Ende          [%dx%d  Zeile %d-%d/%d  Spalte %d]",
            g_cols, g_rows, nrows ? voff + 1 : 0, voff + shown, nrows, hoff);
    put_window(top, 0, C - 1);          /* leave last cell to avoid wrap */
    put_cap(T.se);
    fflush(stdout);
}

static int getbyte(int ms)
{
    struct pollfd p;
    unsigned char c;
    p.fd = 0; p.events = POLLIN; p.revents = 0;
    if (poll(&p, 1, ms) > 0 && (p.revents & POLLIN) && read(0, &c, 1) == 1)
        return (int)c;
    return -1;
}

/* ask the terminal its real size via the cursor-position report (u7/DSR):
   park the cursor far off-screen so the terminal clamps to its own maximum,
   request the position and parse the ESC[<rows>;<cols>R answer. Works on a
   serial 97801/vt100 where TIOCGWINSZ has no idea of the (e.g. 132-column)
   width. Returns 0 and fills rows/cols on success, -1 if unsupported. */
static int probe_dsr(int *rows, int *cols)
{
    int c, r = 0, cc = 0, st = 0, n = 0;

    mv(PARK_R - 1, PARK_C - 1);         /* 0-based; cm's %i makes it 33;132 */
    tputs(T.u7, 1, outc);
    fflush(stdout);
    while (n++ < 32) {
        c = getbyte(300);
        if (c < 0) break;
        switch (st) {
        case 0: if (c == 0x1b) st = 1; break;
        case 1: st = (c == '[') ? 2 : (c == 0x1b ? 1 : 0); break;
        case 2: if (c >= '0' && c <= '9') r = r * 10 + (c - '0');
                else if (c == ';') st = 3; else return -1; break;
        case 3: if (c >= '0' && c <= '9') cc = cc * 10 + (c - '0');
                else if (c == 'R') { *rows = r; *cols = cc; return (r > 0 && cc > 0) ? 0 : -1; }
                else return -1; break;
        }
    }
    return -1;
}

/* current terminal size. EXPLICIT wins over AUTO, because a terminal like
   the 97801 answers the cursor-position report with a stable-but-wrong size
   that would otherwise mask what the user intends:
   1. -g WxH          (pinned on the command line),
   2. $LINES/$COLUMNS (user sets them to the terminal's menu mode),
   3. DSR/u7 probe    (ONLY with -p: twice, must agree. Off by default
                      because the request upsets some terminals, e.g. the
                      97801 needs a reset afterwards),
   4. TIOCGWINSZ      (pty/telnet/LAT, where the size is negotiated),
   5. termcap li/co   (nominal).
   The +/- keys override all of this at runtime with a fixed preset. */
static void measure(void)
{
    int r = 0, c = 0, r2 = 0, c2 = 0;
    char *el, *ec;

    if (g_fixed) return;                        /* -g pins the size */

    el = getenv("LINES"); ec = getenv("COLUMNS");
    r = el ? atoi(el) : 0; c = ec ? atoi(ec) : 0;
    if (r >= 4 && c >= 20) { g_rows = r; g_cols = c; return; }

    r = c = 0;
    if (g_probe && isatty(0) && isatty(1) &&
        probe_dsr(&r, &c) == 0 && probe_dsr(&r2, &c2) == 0 &&
        r == r2 && c == c2 && r >= 4 && c >= 20) {
        g_rows = r; g_cols = c; return;
    }
#ifdef TIOCGWINSZ
    {
        struct winsize ws;
        if (ioctl(1, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 4 && ws.ws_col > 10) {
            g_rows = ws.ws_row; g_cols = ws.ws_col; return;
        }
    }
#endif
    g_rows = T.li; g_cols = T.co;
}

static int readkey(void)
{
    char seq[16];
    int c = getbyte(-1), n = 0, d;

    if (c < 0) return K_NONE;
    if (c != 0x1b) {
        switch (c) {
        case 'w': case 'W': return K_UP;
        case 'y': case 'Y': return K_DOWN;
        case 'a': case 'A': return K_LEFT;
        case 's': case 'S': return K_RIGHT;
        case 'q': case 'Q': return K_QUIT;
        case 'r': case 'R': return K_RELOAD;
        case '+': return K_BIGGER;
        case '-': return K_SMALLER;
        }
        return K_NONE;
    }
    /* collect a terminal escape sequence and match ku/kd/kl/kr */
    seq[n++] = (char)c;
    while (n < (int)sizeof seq - 1 && (d = getbyte(80)) >= 0) {
        seq[n++] = (char)d;
        if ((d >= 'A' && d <= 'Z') || d == '~') break;
    }
    seq[n] = 0;
    if (!strcmp(seq, T.ku)) return K_UP;
    if (!strcmp(seq, T.kd)) return K_DOWN;
    if (!strcmp(seq, T.kl)) return K_LEFT;
    if (!strcmp(seq, T.kr)) return K_RIGHT;
    if (n >= 3 && (seq[1] == '[' || seq[1] == 'O')) {   /* generic fallback */
        switch (seq[n - 1]) {
        case 'A': return K_UP;
        case 'B': return K_DOWN;
        case 'C': return K_RIGHT;
        case 'D': return K_LEFT;
        }
    }
    return K_NONE;
}

static void cooked(void)
{
    if (tio_raw) { tcsetattr(0, TCSANOW, &saved_tio); tio_raw = 0; }
    put_cap(T.ve);                      /* show cursor */
    put_cap(T.me);
    fputs("\r\n", stdout);
    fflush(stdout);
}
static void raw(void)
{
    struct termios t;
    if (!isatty(0)) return;
    if (tcgetattr(0, &saved_tio) < 0) return;
    t = saved_tio;
    t.c_iflag &= ~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    t.c_oflag &= ~OPOST;
    t.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
    t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSANOW, &t) == 0) tio_raw = 1;
    put_cap(T.vi);                      /* hide cursor */
}

/* -d: show what the terminal returns to a cursor-position request, plus the
   size the fallback cascade would pick. For investigating odd terminals. */
static void diag(void)
{
    unsigned char buf[80];
    char *term = getenv("TERM");
    int c, n = 0, i;

    printf("TERM=%s   u7 in terminfo deklariert=%s\n",
           term ? term : "(leer)", g_has_dsr ? "ja" : "nein");
    if (!isatty(0) || !isatty(1)) { printf("stdin/stdout ist kein Terminal.\n"); return; }

    raw();
    mv(PARK_R - 1, PARK_C - 1);
    tputs(T.u7, 1, outc);
    fflush(stdout);
    while (n < (int)sizeof buf - 1) { c = getbyte(400); if (c < 0) break; buf[n++] = (unsigned char)c; }
    cooked();

    printf("gesendet u7 = ");
    for (i = 0; T.u7[i]; i++) { unsigned char ch = T.u7[i]; if (ch < 32) printf("^%c", ch + 64); else putchar(ch); }
    printf("\nAntwort (%d Byte) = ", n);
    for (i = 0; i < n; i++) { unsigned char ch = buf[i]; if (ch < 32) printf("^%c", ch + 64); else putchar(ch); }
    putchar('\n');
    measure();
    printf("Fallback-Groesse (ohne DSR) = %dx%d\n", g_cols, g_rows);
}

static void on_sig(int s) { (void)s; cooked(); _exit(0); }

int main(int argc, char **argv)
{
    int voff = 0, hoff = 0, i, R, C, datarows, hstep, diagmode = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-f") && i + 1 < argc) g_file = argv[++i];
        else if (!strcmp(argv[i], "-g") && i + 1 < argc) {
            int gc = 0, gr = 0;
            if (sscanf(argv[++i], "%dx%d", &gc, &gr) == 2 && gc >= 20 && gr >= 4) {
                g_cols = gc; g_rows = gr; g_fixed = 1;
            }
        }
        else if (!strcmp(argv[i], "-p")) g_probe = 1;
        else if (!strcmp(argv[i], "-d")) diagmode = 1;
        else { fprintf(stderr, "usage: %s [-f cachefile] [-g COLSxROWS] [-p] [-d]\n", argv[0]); return 2; }
    }

    init_term();
    if (diagmode) { diag(); return 0; }
    if (reload() < 0)
        fprintf(stderr, "latcview: %s noch nicht vorhanden - leere Anzeige\n", g_file);

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    raw();
    measure();                          /* passive sizing (+ DSR only if -p) */
    for (i = 0; i < NPRESETS; i++)      /* sync +/- to the current size */
        if (g_presets[i].c == g_cols && g_presets[i].r == g_rows) { g_pidx = i; break; }
    put_cap(T.cl);                      /* clear once */

    for (;;) {
        int k;
        R = scr_rows(); C = scr_cols();
        datarows = R - 5; if (datarows < 1) datarows = 1;
        hstep = C / 2; if (hstep < 1) hstep = 1;

        if (voff > nrows - datarows) voff = nrows - datarows;
        if (voff < 0) voff = 0;
        if (hoff > maxlen - C) hoff = maxlen - C;
        if (hoff < 0) hoff = 0;

        draw(voff, hoff);
        k = readkey();
        if (k == K_QUIT) break;
        else if (k == K_UP) voff--;
        else if (k == K_DOWN) voff++;
        else if (k == K_LEFT) hoff -= hstep;
        else if (k == K_RIGHT) hoff += hstep;
        else if (k == K_RELOAD) { reload(); put_cap(T.cl); }   /* cache only */
        else if (k == K_BIGGER) {
            if (g_pidx < NPRESETS - 1) g_pidx++;
            g_cols = g_presets[g_pidx].c; g_rows = g_presets[g_pidx].r;
            g_fixed = 1; hoff = 0; put_cap(T.cl);
        }
        else if (k == K_SMALLER) {
            if (g_pidx > 0) g_pidx--;
            g_cols = g_presets[g_pidx].c; g_rows = g_presets[g_pidx].r;
            g_fixed = 1; hoff = 0; put_cap(T.cl);
        }
    }

    cooked();
    return 0;
}
