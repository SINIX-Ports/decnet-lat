/*
 * falsrv.c - DAP / FAL server (DECnet object 17) for SINIX: lets a VMS
 * system (or dndir & co.) do DIR, TYPE, COPY, DELETE, RENAME on PCD5T::.
 *
 * dnhost starts one falsrv per session (falgw.c) and relays the NSP
 * messages over a bidirectional STREAMS pipe on fd 0, framed like the
 * local DECnet API: 2 bytes length (LE), 1 byte type, payload.
 *   in : AUTH  user\0password\0defaultuser\0     (first frame)
 *        DATA  one NSP message from the remote (may hold several DAP
 *              messages, VMS blocks them)
 *   out: OK / FAIL (answer to AUTH), DATA (one DAP message each)
 *
 * falsrv starts as root, checks the password against /etc/shadow (or uses
 * the configured default account when the remote gave none), then changes
 * to that user (setgid, initgroups, setuid) and works in its home
 * directory - every file access runs with that user's rights.
 *
 * File names: VMS syntax ([DIR.SUB]NAME.EXT;VER, [.SUB] relative, device
 * and version ignored) or Unix paths ("/etc/motd", relative to home);
 * case-insensitive lookup (VMS sends upper case). Directories are listed
 * as NAME.DIR. Text files go as variable records with implied carriage
 * control (one line each), other files as fixed 512-byte records (the last
 * one padded; the size is reported exactly).
 *
 * Message layouts mirror Torsten Buelck's DAP client (dap/dap.c), which
 * follows the DAP 5.6 specification and dnprogs.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <shadow.h>
#include <crypt.h>

#define FMAX     8192               /* frame payload */
#define FR_AUTH   1
#define FR_DATA   2
#define FR_OK     3
#define FR_FAIL   4

/* DAP message types */
enum { CONFIG = 1, ATTRIB = 2, ACCESS = 3, CONTROL = 4, CONTINUE = 5, ACK = 6,
       ACCOMP = 7, DATA = 8, STATUS = 9, KEYDEF = 10, ALLOC = 11, SUMMARY = 12,
       DATE = 13, PROTECT = 14, NAME = 15, ACL = 16 };

#define NT_FILESPEC  1
#define NT_FILENAME  2
#define NT_DIRECTORY 4

/* status codes: MACCODE << 12 | MICCODE (octal like the spec) */
#define ST_FNF   0x4032             /* open error, file not found */
#define ST_DNF   0x4020             /* open error, directory not found */
#define ST_SYN   0x4097             /* open error, syntax (0227) */
#define ST_OPEN  0x4000             /* open error, unspecified (e.g. no access) */
#define ST_EOF   0x5027             /* end of file (047) */
#define ST_XFER  0x5000             /* transfer error, unspecified */
#define ST_UNSUP 0x2000             /* unsupported */

static int verbose;
static int trace = 0;                       /* message types to the log (no DATA) */
static unsigned clbufsiz = 4096;    /* client's BUFSIZ from its CONFIG */

/* ---------------- log ---------------- */

static void logm(const char *fmt, const char *a, const char *b)
{
	fprintf(stderr, "falsrv[%ld]: ", (long)getpid());
	fprintf(stderr, fmt, a ? a : "", b ? b : "");
	fputc('\n', stderr);
}

/* raw message dump for protocol diagnosis (at most 48 bytes) */
static void logx(const char *what, const unsigned char *b, long n)
{
	long i;
	fprintf(stderr, "falsrv[%ld]: %s:", (long)getpid(), what);
	for (i = 0; i < n && i < 48; i++) fprintf(stderr, " %02x", b[i]);
	fprintf(stderr, n > 48 ? " ...\n" : "\n");
}

/* ---------------- frames on fd 0 ---------------- */

static int readn(unsigned char *p, int n)
{
	int got = 0, r;
	while (got < n) {
		r = (int)read(0, p + got, (unsigned)(n - got));
		if (r <= 0) return -1;
		got += r;
	}
	return 0;
}

static int get_frame(int *type, unsigned char *buf, int *len)
{
	unsigned char h[3];
	int n;
	if (readn(h, 3)) return -1;
	n = h[0] | (h[1] << 8);
	if (n > FMAX) return -1;
	if (n && readn(buf, n)) return -1;
	*type = h[2];
	*len = n;
	return 0;
}

static void put_frame(int type, const unsigned char *p, int n)
{
	unsigned char h[3];
	h[0] = (unsigned char)(n & 0xff); h[1] = (unsigned char)(n >> 8); h[2] = (unsigned char)type;
	if (write(0, h, 3) != 3 || (n && write(0, p, (unsigned)n) != n)) {
		logm("pipe to dnhost gone%s%s", 0, 0);
		exit(1);
	}
}

/* one DAP message (with LENGTH field), as its own NSP message */
static void send_dap(int type, const unsigned char *body, long len)
{
	unsigned char buf[FMAX];
	long n = 0;

	if (len > FMAX - 8) len = FMAX - 8;
	buf[n++] = (unsigned char)type;
	if (len < 256) {
		buf[n++] = 0x02;
		buf[n++] = (unsigned char)len;
	} else {
		buf[n++] = 0x06;
		buf[n++] = (unsigned char)(len & 0xff);
		buf[n++] = (unsigned char)(len >> 8);
	}
	if (len) memcpy(buf + n, body, (size_t)len);
	n += len;
	if (verbose || (trace && type != DATA)) {
		char t[16];
		sprintf(t, "%d/%ld", type, len);
		logm("-> DAP %s%s", t, 0);
	}
	put_frame(FR_DATA, buf, (int)n);
}

static void send_status(int code)
{
	unsigned char b[2];
	b[0] = (unsigned char)(code & 0xff); b[1] = (unsigned char)(code >> 8);
	send_dap(STATUS, b, 2);
}

static void send_ack(void) { send_dap(ACK, (const unsigned char *)0, 0); }

static void send_accomp(void)
{
	unsigned char f = 2;                    /* CMPFUNC response */
	send_dap(ACCOMP, &f, 1);
}

/* ---------------- field helpers ---------------- */

static long ex_len(const unsigned char *p, long max)
{
	long i = 0;
	while (i < max && (p[i] & 0x80)) i++;
	return i < max ? i + 1 : max;
}

static unsigned long ex_val(const unsigned char *p, long n)
{
	unsigned long v = 0;
	long i;
	int bit = 0;
	for (i = 0; i < n && bit < 28; i++, bit += 7)
		v |= (unsigned long)(p[i] & 0x7f) << bit;
	return v;
}

/* extensible field: 7 bits per byte, low first, 0x80 = more follows */
static long put_ex(unsigned char *p, unsigned long v)
{
	long n = 0;
	do {
		p[n] = (unsigned char)(v & 0x7f);
		v >>= 7;
		if (v) p[n] |= 0x80;
		n++;
	} while (v);
	return n;
}

/* image field: count byte + little endian value (minimal length) */
static long put_img(unsigned char *p, unsigned long v)
{
	long n = 0;
	while (v) { p[1 + n++] = (unsigned char)(v & 0xff); v >>= 8; }
	p[0] = (unsigned char)n;
	return n + 1;
}

static long put_str(unsigned char *p, const char *s)
{
	size_t l = strlen(s);
	if (l > 255) l = 255;
	p[0] = (unsigned char)l;
	memcpy(p + 1, s, l);
	return (long)l + 1;
}

/* ---------------- authentication ---------------- */

static void lower(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 32; }

static int auth(void)
{
	unsigned char buf[FMAX];
	char user[64], pass[64], def[64], *h;
	struct passwd *pw;
	struct spwd *sp;
	int type, len, o = 0, nopw = 0;

	if (get_frame(&type, buf, &len) || type != FR_AUTH) return -1;
	buf[len < FMAX ? len : FMAX - 1] = 0;
	/* three NUL-terminated strings: user, password, default account */
	user[0] = pass[0] = def[0] = 0;
	if (o < len) { strncpy(user, (char *)buf + o, sizeof user - 1); o += (int)strlen((char *)buf + o) + 1; }
	if (o < len) { strncpy(pass, (char *)buf + o, sizeof pass - 1); o += (int)strlen((char *)buf + o) + 1; }
	if (o < len) { strncpy(def, (char *)buf + o, sizeof def - 1); }
	user[sizeof user - 1] = pass[sizeof pass - 1] = def[sizeof def - 1] = 0;
	memset(buf, 0, sizeof buf);

	if (!user[0]) {
		if (!def[0]) { logm("no user given and no default account - refused%s%s", 0, 0); goto fail; }
		strcpy(user, def);
		nopw = 1;
	}
	if (!(pw = getpwnam(user))) {           /* VMS sends user names in upper case */
		lower(user);
		pw = getpwnam(user);
	}
	if (!pw) { logm("unknown user %s%s", user, 0); goto fail; }
	if (!nopw) {
		sp = getspnam(pw->pw_name);
		h = sp ? sp->sp_pwdp : pw->pw_passwd;
		if (!h || !*h || strlen(h) < 13) { logm("user %s: no usable password%s", user, 0); goto fail; }
		if (strcmp(crypt(pass, h), h)) {
			char lp[64];
			strcpy(lp, pass);
			lower(lp);                      /* an unquoted DCL string is upper case */
			if (strcmp(crypt(lp, h), h)) { logm("user %s: wrong password%s", user, 0); memset(lp, 0, sizeof lp); goto fail; }
			memset(lp, 0, sizeof lp);
		}
	}
	memset(pass, 0, sizeof pass);
	/* become the user; nothing to do if we already are (tests without root) */
	if (getuid() != pw->pw_uid &&
	    (setgid(pw->pw_gid) || initgroups(pw->pw_name, pw->pw_gid) || setuid(pw->pw_uid))) {
		logm("cannot become %s%s", pw->pw_name, 0);
		goto fail;
	}
	if (chdir(pw->pw_dir)) chdir("/");
	umask(022);
	put_frame(FR_OK, (const unsigned char *)pw->pw_name, (int)strlen(pw->pw_name));
	logm("session as %s%s", pw->pw_name, nopw ? " (default account)" : "");
	return 0;
fail:
	memset(pass, 0, sizeof pass);
	put_frame(FR_FAIL, (const unsigned char *)0, 0);
	return -1;
}

/* ---------------- file names ---------------- */

static int ci_eq(const char *a, const char *b)
{
	for (; *a && *b; a++, b++) {
		int x = *a, y = *b;
		if (x >= 'a' && x <= 'z') x -= 32;
		if (y >= 'a' && y <= 'z') y -= 32;
		if (x != y) return 0;
	}
	return *a == *b;
}

/* VMS wildcards: * any, % or ? one character; case-insensitive */
static int wmatch(const char *p, const char *s)
{
	for (; *p; p++, s++) {
		if (*p == '*') {
			for (;;) {
				if (wmatch(p + 1, s)) return 1;
				if (!*s) return 0;
				s++;
			}
		}
		if (!*s) return 0;
		if (*p != '%' && *p != '?') {
			int x = *p, y = *s;
			if (x >= 'a' && x <= 'z') x -= 32;
			if (y >= 'a' && y <= 'z') y -= 32;
			if (x != y) return 0;
		}
	}
	return !*s;
}

/* "*.*" also matches a name without a dot (VMS: NAME. has an empty type) */
static int name_match(const char *pat, const char *name)
{
	char t[300];
	if (wmatch(pat, name)) return 1;
	if (!strchr(name, '.') && strlen(name) < sizeof t - 2) {
		sprintf(t, "%s.", name);
		return wmatch(pat, t);
	}
	return 0;
}

/* find a directory entry ignoring case; out = real name */
static int ci_lookup(const char *dir, const char *name, char *out)
{
	DIR *d;
	struct dirent *e;
	char p[1024];
	struct stat st;

	sprintf(p, "%s/%s", dir[0] ? dir : ".", name);
	if (stat(p, &st) == 0) { strcpy(out, name); return 0; }
	if (!(d = opendir(dir[0] ? dir : "."))) return -1;
	while ((e = readdir(d)) != 0)
		if (ci_eq(e->d_name, name)) {
			strcpy(out, e->d_name);
			closedir(d);
			return 0;
		}
	closedir(d);
	return -1;
}

/* resolve a directory path component by component (case-insensitive) */
static int resolve_dir(const char *in, char *out)
{
	char tmp[1024], *c, *nx, real[300];

	strcpy(out, in[0] == '/' ? "/" : "");
	strncpy(tmp, in, sizeof tmp - 1); tmp[sizeof tmp - 1] = 0;
	for (c = tmp; c && *c; c = nx) {
		nx = strchr(c, '/');
		if (nx) *nx++ = 0;
		if (!*c) continue;
		if (ci_lookup(out, c, real)) return -1;
		if (out[0] && out[strlen(out) - 1] != '/') strcat(out, "/");
		strcat(out, real);
	}
	return 0;
}

/* VMS or Unix spec -> directory (resolved, "" = home) + name part */
static int map_spec(const char *spec, char *dir, char *name)
{
	char s[512], d[512], *p, *q;

	strncpy(s, spec, sizeof s - 1); s[sizeof s - 1] = 0;
	while (s[0] == ' ') memmove(s, s + 1, strlen(s));
	p = s + strlen(s);
	while (p > s && p[-1] == ' ') *--p = 0;
	if (s[0] == '"' && p > s + 1 && p[-1] == '"') { p[-1] = 0; memmove(s, s + 1, strlen(s)); }
	if ((p = strrchr(s, ';')) != 0) *p = 0;            /* version */
	d[0] = 0;
	if (strchr(s, '/')) {                              /* Unix path */
		p = strrchr(s, '/');
		*p = 0;
		strcpy(d, s[0] || spec[0] == '/' ? s : "/");
		if (!s[0]) strcpy(d, "/");
		strcpy(name, p + 1);
	} else {
		p = strchr(s, ':');                            /* device: ignored */
		q = p ? p + 1 : s;
		if (*q == '[' || *q == '<') {
			char close = *q == '[' ? ']' : '>';
			char *e = strchr(q, close);
			if (!e) return -1;
			*e = 0;
			q++;
			if (*q == '.') { q++; strcpy(d, q); }         /* [.A.B] relative */
			else if (*q) { d[0] = '/'; strcpy(d + 1, q); } /* [A.B] absolute */
			for (p = d; *p; p++) if (*p == '.') *p = '/';
			q = e + 1;
		}
		strcpy(name, q);
		if (name[0] && name[strlen(name) - 1] == '.') name[strlen(name) - 1] = 0;   /* NAME. */
	}
	if (resolve_dir(d, dir)) return -2;
	return 0;
}

/* full path of an existing (or new) entry in dir */
static void join(char *out, const char *dir, const char *name)
{
	if (!dir[0]) strcpy(out, name);
	else if (dir[strlen(dir) - 1] == '/') sprintf(out, "%s%s", dir, name);
	else sprintf(out, "%s/%s", dir, name);
}

/* directory for the NAME message: VMS style [HOME.SMITH] if every
   component is a valid VMS name (A-Z 0-9 $ _ -), else the Unix path */
static void vms_dir(char *out, const char *absdir)
{
	const char *p;
	char *o = out;
	int ok = 1;

	for (p = absdir; *p; p++)
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
		      *p == '$' || *p == '_' || *p == '-' || *p == '/'))
			ok = 0;
	if (!ok || strcmp(absdir, "/") == 0) { strcpy(out, absdir); return; }
	*o++ = '[';
	for (p = absdir + 1; *p; p++) {
		if (*p == '/') { if (p[1]) *o++ = '.'; }
		else *o++ = (char)(*p >= 'a' && *p <= 'z' ? *p - 32 : *p);
	}
	*o++ = ']';
	*o = 0;
}

static void abs_dir(char *out, const char *dir)
{
	char cwd[512];
	if (dir[0] == '/') { strcpy(out, dir); }
	else {
		if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, "/");
		if (dir[0]) sprintf(out, "%s/%s", strcmp(cwd, "/") ? cwd : "", dir);
		else strcpy(out, cwd);
	}
	if (out[strlen(out) - 1] != '/') strcat(out, "/");
}

/* ---------------- attribute messages ---------------- */

static void send_attrib(const struct stat *st, int text)
{
	unsigned char b[64];
	long n = 0;
	unsigned long size = (unsigned long)st->st_size;
	unsigned long blocks = (size + 511) / 512;

	/* menu DATATYPE ORG RFM RAT BLS MRS ALQ | HBK EBK FFB */
	n += put_ex(b + n, 0x7fUL | (1UL << 17) | (1UL << 18) | (1UL << 19));
	b[n++] = text ? 0x01 : 0x02;            /* DATATYPE ASCII / IMAGE */
	b[n++] = 0x00;                          /* ORG SEQ */
	b[n++] = text ? 2 : 1;                  /* RFM VAR / FIX */
	b[n++] = text ? 0x02 : 0x00;            /* RAT CR / none */
	b[n++] = 0x00; b[n++] = 0x02;           /* BLS 512 */
	b[n++] = text ? 0 : 0x00;               /* MRS 0 / 512 */
	b[n++] = text ? 0 : 0x02;
	n += put_img(b + n, blocks);            /* ALQ */
	n += put_img(b + n, blocks);            /* HBK */
	n += put_img(b + n, size / 512 + 1);    /* EBK */
	b[n++] = (unsigned char)((size % 512) & 0xff);   /* FFB */
	b[n++] = (unsigned char)((size % 512) >> 8);
	send_dap(ATTRIB, b, n);
}

static void send_date(const struct stat *st)
{
	static const char *mon[] = { "JAN","FEB","MAR","APR","MAY","JUN",
	                             "JUL","AUG","SEP","OCT","NOV","DEC" };
	unsigned char b[64];
	char t[24];
	struct tm *tm = localtime(&st->st_mtime);
	long n = 0;

	n += put_ex(b + n, 0x03);               /* CDT RDT */
	sprintf(t, "%02d-%s-%02d %02d:%02d:%02d", tm->tm_mday, mon[tm->tm_mon],
	        tm->tm_year % 100, tm->tm_hour, tm->tm_min, tm->tm_sec);
	memcpy(b + n, t, 18); n += 18;          /* creation (we only know mtime) */
	memcpy(b + n, t, 18); n += 18;          /* revision */
	send_dap(DATE, b, n);
}

static void send_protect(const struct stat *st)
{
	unsigned char b[64];
	char own[48];
	struct passwd *pw = getpwuid(st->st_uid);
	long n = 0;
	int m = (int)st->st_mode;
	/* VMS: a set bit DENIES; bits read, write, execute, delete */
#define DENY(r, w, x) ((((r) ? 0 : 1) | ((w) ? 0 : 2) | ((x) ? 0 : 4) | ((w) ? 0 : 8)))

	/* VMS shows the owner as UIC [group,member] (octal) */
	(void)pw;
	sprintf(own, "[%o,%o]", (unsigned)st->st_gid, (unsigned)st->st_uid);
	n += put_ex(b + n, 0x1f);               /* OWNER SYS OWN GRP WLD */
	n += put_str(b + n, own);
	n += put_ex(b + n, DENY(m & 0400, m & 0200, m & 0100));   /* system = owner */
	n += put_ex(b + n, DENY(m & 0400, m & 0200, m & 0100));
	n += put_ex(b + n, DENY(m & 0040, m & 0020, m & 0010));
	n += put_ex(b + n, DENY(m & 0004, m & 0002, m & 0001));
	send_dap(PROTECT, b, n);
}

/* extended attributes we have nothing to say about: empty menu */
static void send_empty(int type)
{
	unsigned char m = 0x00;
	send_dap(type, &m, 1);
}

/* the attribute messages the client asked for in DISPLAY, in DAP order:
   (ATTRIB already sent) ALLOC, SUMMARY, DATE, PROTECT */
static void send_display(const struct stat *st, unsigned long display)
{
	if (display & 0x04) send_empty(ALLOC);
	if (display & 0x08) send_empty(SUMMARY);
	if (display & 0x10) send_date(st);
	if (display & 0x20) send_protect(st);
}

static void send_name(int type, const char *s)
{
	unsigned char b[300];
	long n = put_ex(b, (unsigned long)type);
	n += put_str(b + n, s);
	send_dap(NAME, b, n);
}

/* ---------------- open file state ---------------- */

static FILE *fp;
static int fmode;                           /* 0 none, 1 read, 2 write */
static int ftext;
static int frfm = 2;                        /* write: record format of the file */
static off_t fsize;
static int put_rac = 3;                     /* RAC of the last CONTROL PUT */
static char fpath[1400];                    /* open file: Unix path ... */
static char fvname[1400];                   /* ... and its name as sent in NAME */
/* attributes the client announced before CREATE */
static int a_rat = -1, a_rfm = -1, a_type = -1;

static int is_text(FILE *f)
{
	unsigned char b[4096];
	size_t n = fread(b, 1, sizeof b, f), i, odd = 0;
	rewind(f);
	for (i = 0; i < n; i++) {
		if (b[i] == 0) return 0;
		if (b[i] < 32 && b[i] != '\n' && b[i] != '\r' && b[i] != '\t' && b[i] != '\f' && b[i] != 27)
			odd++;
	}
	return odd * 20 <= n;                   /* at most 5 % control characters */
}

static int errno_status(void)
{
	return errno == ENOENT ? ST_FNF : errno == ENOTDIR ? ST_DNF : ST_OPEN;
}

/* next record into r (without RECNUM); 1 = got one, 0 = EOF */
static int read_record(unsigned char *r, long *n)
{
	long max = (long)clbufsiz - 16;
	if (max > FMAX - 32) max = FMAX - 32;
	if (max < 64) max = 64;
	if (ftext) {
		long i = 0;
		int c;
		while (i < max && (c = getc(fp)) != EOF) {
			if (c == '\n') { *n = i; if (i && r[i - 1] == '\r') (*n)--; return 1; }
			r[i++] = (unsigned char)c;
		}
		*n = i;
		return i > 0;
	} else {
		size_t got = fread(r, 1, 512, fp);
		if (got == 0) return 0;
		if (got < 512) memset(r + got, 0, 512 - got);    /* FIX: pad the last one */
		*n = 512;
		return 1;
	}
}

static void send_record(const unsigned char *r, long n)
{
	unsigned char b[FMAX];
	b[0] = 0;                               /* RECNUM: empty image field */
	memcpy(b + 1, r, (size_t)n);
	send_dap(DATA, b, n + 1);
}

/* ---------------- DAP functions ---------------- */

static void do_directory(const char *spec, unsigned long display)
{
	char dir[1024], pat[300], adir[1024], path[1400];
	DIR *d;
	struct dirent *e;
	struct stat st;
	char *names[2048];
	int cnt = 0, i, j, sent = 0;

	if (map_spec(spec, dir, pat)) { send_status(ST_DNF); return; }
	if (!pat[0]) strcpy(pat, "*.*");
	if (!(d = opendir(dir[0] ? dir : "."))) { send_status(errno_status()); return; }
	while ((e = readdir(d)) != 0 && cnt < 2048) {
		if (e->d_name[0] == '.' && pat[0] != '.') continue;   /* hidden, like ls */
		names[cnt] = (char *)malloc(strlen(e->d_name) + 1);
		if (!names[cnt]) break;
		strcpy(names[cnt++], e->d_name);
	}
	closedir(d);
	for (i = 1; i < cnt; i++)                    /* sort by name */
		for (j = i; j > 0 && strcmp(names[j - 1], names[j]) > 0; j--) {
			char *t = names[j]; names[j] = names[j - 1]; names[j - 1] = t;
		}
	abs_dir(path, dir);
	vms_dir(adir, path);
	for (i = 0; i < cnt; i++) {
		char shown[320];
		join(path, dir, names[i]);
		if (stat(path, &st)) continue;
		if (S_ISDIR(st.st_mode)) sprintf(shown, "%.300s.DIR", names[i]);
		else strcpy(shown, names[i]);
		if (!name_match(pat, shown) && !name_match(pat, names[i])) continue;
		if (!sent) send_name(NT_DIRECTORY, adir);
		send_name(NT_FILENAME, shown);
		if (display & 0x01) send_attrib(&st, !S_ISDIR(st.st_mode));
		if (display & 0x10) send_date(&st);
		if (display & 0x20) send_protect(&st);
		send_ack();
		sent++;
	}
	for (i = 0; i < cnt; i++) free(names[i]);
	if (!sent) send_status(ST_FNF);
	else send_accomp();
}

static void do_open(const char *spec, unsigned long display)
{
	char dir[1024], name[300], real[300], path[1400], adir[1024];
	struct stat st;

	if (map_spec(spec, dir, name) || !name[0]) { send_status(ST_FNF); return; }
	if (ci_lookup(dir, name, real)) { send_status(ST_FNF); return; }
	join(path, dir, real);
	if (stat(path, &st) || S_ISDIR(st.st_mode)) { send_status(ST_FNF); return; }
	if (!(fp = fopen(path, "r"))) { send_status(errno_status()); return; }
	fmode = 1;
	ftext = is_text(fp);
	fsize = st.st_size;
	send_attrib(&st, ftext);
	send_display(&st, display);
	strcpy(fpath, path);
	abs_dir(adir, dir);
	vms_dir(fvname, adir);
	strcat(fvname, real);
	if (display & 0x100) send_name(NT_FILESPEC, fvname);
	send_ack();
	logm("open %s%s", path, ftext ? " (text)" : " (binary)");
}

static void do_create(const char *spec, unsigned long display)
{
	char dir[1024], name[300], real[300], path[1400], adir[1024];

	if (map_spec(spec, dir, name) || !name[0]) { send_status(ST_SYN); return; }
	if (ci_lookup(dir, name, real) == 0) strcpy(name, real);   /* existing: same case */
	else { char *p; for (p = name; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32; }
	join(path, dir, name);
	if (!(fp = fopen(path, "w"))) { send_status(errno_status()); return; }
	fmode = 2;
	frfm = a_rfm;
	/* text: implied carriage control or ASCII data type; stream formats
	   (STM, STMLF, STMCR) carry their terminators in the records */
	ftext = (a_rat >= 0 && (a_rat & 0x02)) || (a_type >= 0 && (a_type & 0x01));
	if (frfm >= 4 && frfm <= 6) ftext = 0;
	/* answer: ATTRIB of the new file (VMS expects it first), then the
	   requested DATE / PROTECT / NAME, then ACK */
	{
		struct stat st;
		if (stat(path, &st) == 0) {
			send_attrib(&st, ftext || a_rat < 0);
			send_display(&st, display);
		}
	}
	strcpy(fpath, path);
	abs_dir(adir, dir);
	vms_dir(fvname, adir);
	strcat(fvname, name);
	if (display & 0x100) send_name(NT_FILESPEC, fvname);
	send_ack();
	logm("create %s%s", path, ftext ? " (text)" : " (binary)");
}

static void do_erase(const char *spec, unsigned long display)
{
	char dir[1024], pat[300], path[1400], ad[1024], vd[1024];
	DIR *d;
	struct dirent *e;
	struct stat st;
	int done = 0, err = 0;

	if (map_spec(spec, dir, pat) || !pat[0]) { send_status(ST_FNF); return; }
	if (!(d = opendir(dir[0] ? dir : "."))) { send_status(errno_status()); return; }
	while ((e = readdir(d)) != 0) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		if (!name_match(pat, e->d_name)) continue;
		join(path, dir, e->d_name);
		if (stat(path, &st) || S_ISDIR(st.st_mode)) continue;
		if (unlink(path)) err = errno;
		else {
			/* the resultant name of each deleted file as a full
			   FILESPEC plus ACK, if the requester asked for names;
			   ACCOMP follows - as VMS FAL does (measured: NAME, ACK,
			   ACCOMP); without the ACK VMS DELETE reports BUG_DAP
			   0001A007 */
			if (display & 0x100) {
				abs_dir(ad, dir);
				vms_dir(vd, ad);
				strcat(vd, e->d_name);
				send_name(NT_FILESPEC, vd);
				send_ack();
			}
			done++;
			logm("deleted %s%s", path, 0);
		}
	}
	closedir(d);
	if (done) send_accomp();
	else { errno = err ? err : ENOENT; send_status(errno_status()); }
}

static char rename_from[1400], rename_fromv[1400];
static unsigned long rename_disp;

static void do_rename_from(const char *spec, unsigned long display)
{
	char dir[1024], name[300], real[300], ad[1024];
	rename_from[0] = 0;
	rename_disp = display;
	if (map_spec(spec, dir, name) || !name[0] || ci_lookup(dir, name, real)) {
		send_status(ST_FNF);
		return;
	}
	join(rename_from, dir, real);
	abs_dir(ad, dir);
	vms_dir(rename_fromv, ad);
	strcat(rename_fromv, real);
	/* acknowledge the access to the old file at once (like an open):
	   its resultant name if asked for, then ACK; the new name follows in
	   a NAME message, answered by do_rename_to */
	if (display & 0x100) send_name(NT_FILESPEC, rename_fromv);
	send_ack();
}

static void do_rename_to(const char *spec)
{
	char dir[1024], name[300], path[1400], *p;
	if (!rename_from[0]) return;
	if (map_spec(spec, dir, name) || !name[0]) { send_status(ST_SYN); rename_from[0] = 0; return; }
	for (p = name; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
	join(path, dir, name);
	if (rename(rename_from, path)) send_status(errno_status());
	else {
		logm("renamed %s -> %s", rename_from, path);
		if (rename_disp & 0x100) {          /* new resultant name */
			char ad[1024], vd[1400];
			abs_dir(ad, dir);
			vms_dir(vd, ad);
			strcat(vd, name);
			send_name(NT_FILESPEC, vd);
		}
		/* ACK after the new name too, then ACCOMP - what VMS FAL sends
		   (measured: NAME old, ACK, NAME new, ACK, ACCOMP); without this
		   ACK VMS RENAME reports a DAP sync error (BUG_DAP) */
		send_ack();
		send_accomp();
	}
	rename_from[0] = 0;
}

/* ACCOMP from the requester: CMPFUNC, optional FOP. VMS DELETE opens the
   file and closes it with FOP bit 22 (delete on close) - seen on the wire
   from VMS FAL (ACCOMP 01 80 80 80 02). PURGE (3) drops a file being
   written (an aborted COPY). */
#define FOP_DLT (1UL << 22)
static void file_close_req(const unsigned char *b, long len)
{
	int func = len > 0 ? b[0] : 1;
	unsigned long fop = len > 1 ? ex_val(b + 1, ex_len(b + 1, len - 1)) : 0;
	int was = fmode;

	if (fp) {
		if (fclose(fp) != 0 && fmode == 2 && func != 3) {
			fp = 0; fmode = 0; send_status(ST_XFER); return;
		}
		fp = 0;
		if ((func == 1 && (fop & FOP_DLT)) || (func == 3 && was == 2)) {
			if (unlink(fpath) == 0) logm("deleted %s%s", fpath, func == 3 ? " (purge)" : " (delete on close)");
			else { fmode = 0; send_status(errno_status()); return; }
		}
	}
	fmode = 0;
	a_rat = a_rfm = a_type = -1;
	send_accomp();
}

static void file_close(void) { file_close_req((const unsigned char *)0, 0); }

/* ---------------- one DAP message ---------------- */

static void dap_message(int type, const unsigned char *b, long len)
{
	const unsigned char *e = b + len;

	if (verbose || (trace && type != DATA)) {
		char t[16];
		sprintf(t, "%d/%ld", type, len);
		logm("<- DAP %s%s", t, 0);
	}
	switch (type) {
	case CONFIG: {
		static const unsigned char cfg[] = {
			0x00, 0x10,                     /* BUFSIZ 4096 */
			0x07,                           /* OSTYPE VAX/VMS (as dnprogs fal) */
			0x03,                           /* FILESYS RMS-32 */
			0x07, 0x02, 0x00, 0x05, 0x00,   /* VERSION 7.2.0.5.0 */
			0xa2, 0xf9, 0xf9, 0xf4, 0xaa, 0x2c  /* SYSCAP (as dnprogs) */
		};
		if (len >= 2) clbufsiz = b[0] | (b[1] << 8);
		if (clbufsiz == 0 || clbufsiz > FMAX) clbufsiz = FMAX;
		send_dap(CONFIG, cfg, sizeof cfg);
		break;
	}
	case ATTRIB: {                          /* before CREATE: what to write */
		long ml = ex_len(b, len);
		unsigned long menu = ex_val(b, ml);
		const unsigned char *p = b + ml;
		if (verbose) logx("client ATTRIB", b, len);
		if (menu & 1) { a_type = p < e ? p[0] & 0x7f : -1; p += ex_len(p, e - p); }
		if (menu & 2) p++;
		if (menu & 4) { a_rfm = p < e ? *p : -1; p++; }
		if (menu & 8) { a_rat = p < e ? p[0] & 0x7f : 0; }
		break;
	}
	case ACCESS: {
		unsigned func;
		long ml, o = 1;
		char spec[300];
		unsigned long display = 0;      /* absent: names only (VMS DIR, $SEARCH) */
		int sl;

		if (len < 3) { send_status(ST_SYN); break; }
		func = b[0];
		ml = ex_len(b + o, len - o); o += ml;          /* ACCOPT */
		sl = o < len ? b[o++] : 0;                      /* FILESPEC */
		if (o + sl > len) sl = (int)(len - o);
		memcpy(spec, b + o, (size_t)sl); spec[sl] = 0;
		o += sl;
		if (o < len) o += ex_len(b + o, len - o);      /* FAC */
		if (o < len) o += ex_len(b + o, len - o);      /* SHR */
		if (o < len) { ml = ex_len(b + o, len - o); display = ex_val(b + o, ml); }
		logm("access %s %s", func == 1 ? "open" : func == 2 ? "create" : func == 3 ? "rename" :
		     func == 4 ? "erase" : func == 6 ? "directory" : "other", spec);
		if (verbose) logx("ACCESS", b, len);
		if (fp) { fclose(fp); fp = 0; fmode = 0; }
		switch (func) {
		case 1: do_open(spec, display); break;
		case 2: do_create(spec, display); break;
		case 3: do_rename_from(spec, display); break;
		case 4: do_erase(spec, display); break;
		case 6: do_directory(spec, display); break;
		default: send_status(ST_UNSUP); break;
		}
		break;
	}
	case NAME: {                            /* new name after ACCESS rename */
		long ml = ex_len(b, len);
		char s[300];
		int sl = ml < len ? b[ml] : 0;
		if (ml + 1 + sl > len) sl = (int)(len - ml - 1);
		if (sl < 0) sl = 0;
		memcpy(s, b + ml + 1, (size_t)sl); s[sl] = 0;
		do_rename_to(s);
		break;
	}
	case CONTROL: {
		unsigned func = len > 0 ? b[0] : 0;
		int rac = 0;
		if (len > 1) {
			long ml = ex_len(b + 1, len - 1);
			if ((ex_val(b + 1, ml) & 1) && 1 + ml < len) rac = b[1 + ml];
		}
		if (verbose) logx("CONTROL", b, len);
		if (func == 2) { send_ack(); break; }                  /* CONNECT */
		if (func == 16 && fp) {                                 /* DISPLAY */
			/* menu: RAC KEY KRF ROP HSH DISPLAY ...: find DISPLAY */
			unsigned long menu = 0, disp = 0x01;
			long o = 1, ml;
			struct stat st;
			if (len > 1) { ml = ex_len(b + 1, len - 1); menu = ex_val(b + 1, ml); o += ml; }
			if (menu & 0x01) o++;                                   /* RAC */
			if ((menu & 0x02) && o < len) o += 1 + b[o];           /* KEY */
			if (menu & 0x04) o++;                                   /* KRF */
			if ((menu & 0x08) && o < len) o += ex_len(b + o, len - o);   /* ROP */
			if ((menu & 0x20) && !(menu & 0x10) && o < len) {
				ml = ex_len(b + o, len - o);
				disp = ex_val(b + o, ml);
			}
			fflush(fp);
			if (stat(fpath, &st) == 0) {
				send_attrib(&st, ftext);
				send_display(&st, disp);
			}
			if (disp & 0x100) send_name(NT_FILESPEC, fvname);
			send_ack();
			break;
		}
		if (func == 6 && fp) { rewind(fp); send_ack(); break; } /* REWIND */
		if (func == 1 && fmode == 1) {                          /* GET */
			unsigned char r[FMAX];
			long n;
			if (rac == 0) {                                     /* one record */
				if (read_record(r, &n)) send_record(r, n);
				else send_status(ST_EOF);
			} else {                                            /* file transfer */
				while (read_record(r, &n)) send_record(r, n);
				send_status(ST_EOF);
			}
			break;
		}
		if (func == 4 && fmode == 2) {                          /* PUT: data follows */
			put_rac = rac;              /* record mode: each record is answered */
			break;
		}
		if (!fp) send_status(ST_UNSUP);
		break;
	}
	case DATA:
		if (fmode == 2 && fp && len > 0) {
			long i = 1 + b[0];              /* skip RECNUM */
			if (i > len) i = len;
			if (len - i > 0 && fwrite(b + i, 1, (size_t)(len - i), fp) != (size_t)(len - i)) {
				send_status(ST_XFER);
				break;
			}
			if (ftext) putc('\n', fp);
			/* record or block access (not file transfer mode): the
			   requester waits for an answer to every PUT */
			if (put_rac != 3 && put_rac != 5) send_ack();
		}
		break;
	case ACCOMP:
		if (verbose) logx("client ACCOMP", b, len);
		file_close_req(b, len);
		break;
	case ALLOC: case KEYDEF: case DATE: case PROTECT: case SUMMARY: case ACL: {
		char t[24];
		sprintf(t, "client msg %d", type);
		if (verbose) logx(t, b, len);
		break;                              /* accepted, not needed */
	}
	case CONTINUE:
		break;
	default:
		send_status(ST_UNSUP);
		break;
	}
}

/* one NSP message: possibly several DAP messages */
static void nsp_message(const unsigned char *b, long n)
{
	long pos = 0;
	while (pos + 2 <= n) {
		int type = b[pos], flags = b[pos + 1];
		long p = pos + 2, len;
		if (flags & 0x01) p++;                     /* STREAMID */
		if (flags & 0x02) {                        /* LENGTH */
			len = b[p++];
			if (flags & 0x04) len |= (long)b[p++] << 8;
		} else
			len = n - p;
		if (flags & 0x08) { p++; len--; }          /* BITCNT */
		if (flags & 0x20) { send_status(ST_UNSUP); return; }   /* SYSPEC */
		if (len < 0 || p + len > n) { send_status(ST_SYN); return; }
		dap_message(type, b + p, len);
		pos = p + len;
	}
}

int main(int argc, char **argv)
{
	unsigned char buf[FMAX];
	int type, len;

	if (argc > 1 && !strcmp(argv[1], "-v")) verbose = trace = 1;
	if (auth()) return 1;
	while (get_frame(&type, buf, &len) == 0)
		if (type == FR_DATA)
			nsp_message(buf, len);
	if (fp) fclose(fp);
	logm("session ended%s%s", 0, 0);
	return 0;
}
