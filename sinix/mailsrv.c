/*
 * mailsrv.c - MAIL-11 receiver (DECnet object 27) for SINIX: VMS MAIL to
 * PCD5T::USER ends up in /var/mail/user, readable with mail / mailx.
 *
 * dnhost starts one mailsrv per incoming link (falgw.c, like falsrv) and
 * relays the NSP messages over a bidirectional STREAMS pipe on fd 0:
 *   in : AUTH user\0password\0default\0node\0   (only node is used)
 *        DATA one NSP message = one MAIL-11 record
 *   out: OK (right away - MAIL-11 has no login), DATA (status records)
 * dnhost answers the connect with the configuration data of dnprogs
 * vmsmaild (protocol 3.1, line mode), so VMS sends:
 *   sender (padded to 12), recipients (each acknowledged; a lone NUL ends
 *   them), To line, CC line, subject, one more record, the text (one
 *   record per line, a lone NUL ends it); then one status per recipient.
 * Protocol as in dnprogs (Christine Caulfield: vmsmaild/receive.c).
 *
 * Delivery: /bin/rmail <user> per recipient, called directly (no shell),
 * the sender as NODE::USER so a reply goes back via MAIL-11 (dnmail and
 * the /etc/mail/mailsurr rule). Unknown users are refused per recipient.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pwd.h>

#define FMAX     8192
#define FR_AUTH  1
#define FR_DATA  2
#define FR_OK    3
#define FR_FAIL  4

#define MAXRCPT  32
#define MAXBODY  (512L * 1024L)     /* refuse bigger messages */

static const unsigned char ST_OK[4] = { 1, 0, 0, 0 };

static void logm(const char *fmt, const char *a, const char *b)
{
	fprintf(stderr, "mailsrv[%ld]: ", (long)getpid());
	fprintf(stderr, fmt, a ? a : "", b ? b : "");
	fputc('\n', stderr);
}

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
	if (write(0, h, 3) != 3 || (n && write(0, p, (unsigned)n) != n)) exit(1);
}

/* next MAIL-11 record into s (NUL-terminated, max-1 chars); length or -1 */
static int record(char *s, int max)
{
	unsigned char buf[FMAX];
	int type, len;
	do {
		if (get_frame(&type, buf, &len)) return -1;
	} while (type != FR_DATA);
	if (len > max - 1) len = max - 1;
	memcpy(s, buf, (size_t)len);
	s[len] = 0;
	return len;
}

static void trim(char *s)
{
	char *e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
	while (*s == ' ') memmove(s, s + 1, strlen(s));
}

/* error status for one recipient: a failure longword, the text, a NUL */
static void refuse(const char *text)
{
	static const unsigned char st[4] = { 0x00, 0x80, 0x7e, 0x00 };   /* low bit 0 = error */
	put_frame(FR_DATA, st, 4);
	put_frame(FR_DATA, (const unsigned char *)text, (int)strlen(text));
	put_frame(FR_DATA, (const unsigned char *)"", 1);
}

/* local user from what VMS sent: maybe NODE::USER, upper case */
static int local_user(const char *in, char *out, int max)
{
	const char *p = strstr(in, "::");
	int i = 0;
	struct passwd *pw;

	p = p ? p + 2 : in;
	while (*p == ' ' || *p == '"') p++;
	for (; *p && *p != ' ' && *p != '"' && i < max - 1; p++) {
		char c = *p;
		if (c >= 'A' && c <= 'Z') c += 32;
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
			return -1;
		out[i++] = c;
	}
	out[i] = 0;
	if (!i || !(pw = getpwnam(out))) return -1;
	return 0;
}

/* "1.10" -> node name from /etc/decnet.nodes or the LAT node cache (a
   node whose MAC is the DECnet MAC of that address); else unchanged */
static void node_name(char *node, int max)
{
	unsigned a, n, addr, m[6];
	char line[300], n1[64], n2[64], *p, *q;
	FILE *f;

	if (sscanf(node, "%u.%u", &a, &n) != 2) return;
	addr = (a << 10) | n;
	if ((f = fopen("/etc/decnet.nodes", "r")) != 0) {
		while (fgets(line, sizeof line, f))
			if (line[0] != '#' && sscanf(line, "%63s %63s", n1, n2) == 2 && !strcmp(n2, node)) {
				strncpy(node, n1, (size_t)max - 1); node[max - 1] = 0;
				fclose(f);
				return;
			}
		fclose(f);
	}
	if ((f = fopen("/var/decnet/nodecache", "r")) != 0) {
		while (fgets(line, sizeof line, f)) {
			if (line[0] == '#' || !(p = strchr(line, ';'))) continue;
			if (!(q = strchr(p + 1, ';'))) continue;
			*q = 0;
			if (sscanf(q + 1, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6 &&
			    m[0] == 0xaa && m[1] == 0 && m[2] == 4 && m[3] == 0 && (m[4] | (m[5] << 8)) == addr) {
				strncpy(node, p + 1, (size_t)max - 1); node[max - 1] = 0;
				fclose(f);
				return;
			}
		}
		fclose(f);
	}
}

/* hand the message to /bin/rmail user (no shell); 0 = delivered */
static int deliver(const char *user, const char *msg, long len)
{
	int p[2], st;
	pid_t pid;
	long off = 0;

	if (pipe(p)) return -1;
	if ((pid = fork()) < 0) return -1;
	if (pid == 0) {
		dup2(p[0], 0);
		close(p[0]); close(p[1]);
		close(1);
		execl("/bin/rmail", "rmail", user, (char *)0);
		_exit(127);
	}
	close(p[0]);
	while (off < len) {
		int w = (int)write(p[1], msg + off, (unsigned)(len - off));
		if (w <= 0) break;
		off += w;
	}
	close(p[1]);
	if (waitpid(pid, &st, 0) < 0) return -1;
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0 && off == len) ? 0 : -1;
}

int main(void)
{
	unsigned char buf[FMAX];
	char node[64], sender[300], rec[FMAX], to[FMAX], cc[FMAX], subject[1024];
	char rcpt[MAXRCPT][64], from[400], date[64];
	char *msg;
	long mlen = 0, mmax = 64L * 1024L;
	int type, len, n, nr = 0, ok[MAXRCPT], i, o, dnmail = 0;
	time_t now;
	struct tm *tm;
	static const char *wd[] = { "Sun","Mon","Tue","Wed","Thu","Fri","Sat" };
	static const char *mo[] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };

	/* AUTH: no login for MAIL-11, only the remote node name is used */
	if (get_frame(&type, buf, &len) || type != FR_AUTH) return 1;
	buf[len < FMAX ? len : FMAX - 1] = 0;
	for (o = 0, i = 0; i < 3 && o < len; i++) o += (int)strlen((char *)buf + o) + 1;
	strncpy(node, o < len ? (char *)buf + o : "", sizeof node - 1);
	node[sizeof node - 1] = 0;
	if (!node[0]) strcpy(node, "UNKNOWN");
	/* our own dnmail sends the short form (To, Subject), VMS the long one */
	if (o < len) o += (int)strlen((char *)buf + o) + 1;
	if (o < len && !strcmp((char *)buf + o, "DNMAIL")) dnmail = 1;
	node_name(node, sizeof node);
	put_frame(FR_OK, (const unsigned char *)"mail", 4);

	/* sender, padded to 12 */
	if (record(sender, sizeof sender) < 0) return 1;
	trim(sender);
	/* recipients until a lone NUL */
	for (;;) {
		char u[64];
		if ((n = record(rec, sizeof rec)) < 0) return 1;
		if (n == 0 || rec[0] == 0) break;
		if (nr < MAXRCPT && local_user(rec, u, sizeof u) == 0) {
			strcpy(rcpt[nr++], u);
			put_frame(FR_DATA, ST_OK, 4);
		} else {
			char t[200];
			sprintf(t, "%%MAIL-E-NOSUCHUSR, no such user %.60s at node SINIX", rec);
			refuse(t);
			logm("refused recipient %s%s", rec, 0);
		}
	}
	/* VMS: To line, CC line, subject, one more record (as vmsmaild);
	   dnmail: To line and subject only */
	cc[0] = 0;
	if (record(to, sizeof to) < 0 || (!dnmail && record(cc, sizeof cc) < 0) ||
	    record(subject, sizeof subject) < 0 || (!dnmail && record(rec, sizeof rec) < 0))
		return 1;

	/* header for rmail: postmark line, then RFC 822 header */
	now = time((time_t *)0);
	tm = localtime(&now);
	{
		/* RFC 822 wants the zone: SVR4 timezone = seconds west of UTC */
		long off = -timezone + (tm->tm_isdst > 0 ? 3600L : 0L);
		char sg = off < 0 ? '-' : '+';
		if (off < 0) off = -off;
		sprintf(date, "%s, %d %s %d %02d:%02d:%02d %c%02ld%02ld", wd[tm->tm_wday], tm->tm_mday,
		        mo[tm->tm_mon], tm->tm_year + 1900, tm->tm_hour, tm->tm_min, tm->tm_sec,
		        sg, off / 3600, (off % 3600) / 60);
	}
	sprintf(from, "%.40s::%.200s", node, sender);
	if (!(msg = (char *)malloc((size_t)mmax))) return 1;
	mlen = sprintf(msg, "From %s %s %s %2d %02d:%02d:%02d %d\n"
	               "From: %s\nDate: %s\nSubject: %.900s\nX-VMSmail-To: %.900s\n%s%.900s%s"
	               "X-Mailer: SINIX DECnetLAT mailsrv (MAIL-11)\n\n",
	               from, wd[tm->tm_wday], mo[tm->tm_mon], tm->tm_mday, tm->tm_hour,
	               tm->tm_min, tm->tm_sec, tm->tm_year + 1900,
	               from, date, subject, to, cc[0] ? "Cc: " : "", cc, cc[0] ? "\n" : "");

	/* text: one record per line until a lone NUL */
	for (;;) {
		if ((n = record(rec, sizeof rec)) < 0) return 1;
		if (n == 1 && rec[0] == 0) break;
		if (mlen + n + 2 > mmax) {
			char *nm;
			if (mmax >= MAXBODY) continue;          /* too big: drop the rest */
			mmax *= 2;
			if (!(nm = (char *)realloc(msg, (size_t)mmax))) return 1;
			msg = nm;
		}
		/* "From " at a line start would split the mailbox */
		if (!strncmp(rec, "From ", 5)) msg[mlen++] = '>';
		memcpy(msg + mlen, rec, (size_t)n);
		mlen += n;
		msg[mlen++] = '\n';
	}

	/* deliver, then one status per recipient (in order) */
	for (i = 0; i < nr; i++) {
		ok[i] = deliver(rcpt[i], msg, mlen) == 0;
		if (ok[i]) logm("mail from %s delivered to %s", from, rcpt[i]);
		else logm("mail from %s: delivery to %s FAILED", from, rcpt[i]);
	}
	for (i = 0; i < nr; i++) {
		if (ok[i]) put_frame(FR_DATA, ST_OK, 4);
		else refuse("%MAIL-E-ERRACTRNS, delivery on SINIX failed");
	}
	free(msg);
	/* wait until the sender disconnects */
	while (get_frame(&type, buf, &len) == 0)
		;
	return 0;
}
