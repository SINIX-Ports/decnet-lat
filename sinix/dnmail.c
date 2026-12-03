/*
 * dnmail.c - send mail to a VMS user over DECnet MAIL-11 (object 27),
 * through the running dnhost:
 *
 *   dnmail [-s subject] [-f sender] [-u user [-p password]] NODE::USER < text
 *
 * Also the delivery command of the /etc/mail/mailsurr rule the package
 * installs, so "mail MYVAX::SMITH" works from any mail program: then stdin
 * is a whole message with header; Subject: is taken from it and the
 * header is skipped. The sender is the local user (VMS shows it as
 * PCD5T::USER, so REPLY comes back here via mailsrv).
 *
 * Protocol as in dnprogs sendvmsmail (Christine Caulfield): connect with
 * the sender in the access control account field; sender, recipient,
 * read status, NUL, To line, subject, one record per line (an empty line
 * as a single space), NUL, read status. A failure status is followed by
 * the error text, which is printed.
 *
 * -u/-p: access control for the connect, for nodes without a default
 * DECnet account for the MAIL object (e.g. -u SMITH). Without -u the
 * file /etc/decnet.mailaccess is consulted: "NODE user [password]" per
 * line - it is world readable, so meant for public guest accounts only;
 * that is how "mail MYVAX::SMITH" via mailsurr gets through.
 *
 * Exit status 0 = delivered, 1 = refused/failed (mailsurr then returns the
 * mail to the sender), 2 = usage.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>

#include "dnclient.h"

#define MAIL_OBJECT 27

static struct dnc *s;

static int put(const char *p, long n)
{
	return dnc_write(s, (const unsigned char *)p, n);
}

/* read the status after recipient / text: 0 = ok, else prints the text */
static int status(const char *what)
{
	unsigned char b[1024];
	long n = dnc_read(s, b, sizeof b, 60000);
	if (n <= 0) { fprintf(stderr, "dnmail: no answer %s\n", what); return -1; }
	if (b[0] & 1) return 0;                     /* low bit set: success */
	fprintf(stderr, "dnmail: refused %s:", what);
	while ((n = dnc_read(s, b, sizeof b - 1, 10000)) > 0 && !(n == 1 && b[0] == 0)) {
		b[n] = 0;
		fprintf(stderr, " %s", (char *)b);
	}
	fputc('\n', stderr);
	return -1;
}

static void upper(char *p) { for (; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32; }

/* access control for node from /etc/decnet.mailaccess, if listed */
static void mailaccess(const char *node, char *user, char *pass)
{
	char line[256], n[64], u[64], p[64];
	FILE *f = fopen("/etc/decnet.mailaccess", "r");
	if (!f) return;
	while (fgets(line, sizeof line, f)) {
		int k;
		if (line[0] == '#') continue;
		p[0] = 0;
		if ((k = sscanf(line, "%63s %63s %63s", n, u, p)) < 2) continue;
		upper(n);
		if (strcmp(n, node)) continue;
		strcpy(user, u);
		strcpy(pass, k == 3 ? p : "");
		break;
	}
	fclose(f);
}

/* "From " postmark or "Name: value" - the start of a mail header */
static int header_line(const char *l)
{
	const char *p = l;
	if (!strncmp(l, "From ", 5)) return 1;
	while ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-')
		p++;
	return p > l && p[0] == ':' && p[1] == ' ';
}

int main(int argc, char **argv)
{
	char subject[512], sender[64], line[2048], node[64], to[300], *user, *c;
	const char *fsender = 0, *acuser = 0, *acpass = 0;
	char fuser[64], fpass[64];
	struct dn_connreq req;
	struct passwd *pw;
	dn_u16 addr;
	int i, reason, header = 0, have;

	subject[0] = 0;
	for (i = 1; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "-s") && i + 1 < argc) { strncpy(subject, argv[++i], sizeof subject - 1); subject[sizeof subject - 1] = 0; }
		else if (!strcmp(argv[i], "-f") && i + 1 < argc) fsender = argv[++i];
		else if (!strcmp(argv[i], "-u") && i + 1 < argc) acuser = argv[++i];
		else if (!strcmp(argv[i], "-p") && i + 1 < argc) acpass = argv[++i];
		else break;
	}
	if (i != argc - 1 || !(c = strstr(argv[i], "::"))) {
		fprintf(stderr, "usage: dnmail [-s subject] [-f sender] [-u user [-p password]] NODE::USER < text\n");
		return 2;
	}
	if ((size_t)(c - argv[i]) >= sizeof node) return 2;
	memcpy(node, argv[i], (size_t)(c - argv[i])); node[c - argv[i]] = 0;
	user = c + 2;
	if (!*user || dnc_resolve(node, &addr)) {
		fprintf(stderr, "dnmail: unknown node %s\n", node);
		return 1;
	}
	upper(node);
	if (!acuser) {
		fuser[0] = fpass[0] = 0;
		mailaccess(node, fuser, fpass);
		if (fuser[0]) { acuser = fuser; acpass = fpass; }
	}
	sprintf(to, "%.60s::%.200s", node, user);
	upper(to);

	/* sender: -f (mailsurr gives the return path, maybe host!user), else
	   the invoking user */
	if (fsender) {
		const char *b = strrchr(fsender, '!');
		strncpy(sender, b ? b + 1 : fsender, sizeof sender - 1);
	} else if ((pw = getpwuid(getuid())) != 0)
		strncpy(sender, pw->pw_name, sizeof sender - 1);
	else
		strcpy(sender, "SINIX");
	sender[sizeof sender - 1] = 0;
	if ((c = strchr(sender, '@')) != 0) *c = 0;
	upper(sender);

	/* a mail header on stdin (from mailsurr / mail)? take Subject: from it */
	if (fgets(line, sizeof line, stdin)) {
		if (header_line(line)) {
			header = 1;
			do {
				char *e = line + strlen(line);
				while (e > line && (e[-1] == '\n' || e[-1] == '\r')) *--e = 0;
				if (!line[0]) break;
				if (!strncmp(line, "Subject: ", 9) && !subject[0])
					strncpy(subject, line + 9, sizeof subject - 1);
			} while (fgets(line, sizeof line, stdin));
		}
	} else
		line[0] = 0;
	if (!subject[0]) strcpy(subject, "(no subject)");

	memset(&req, 0, sizeof req);
	req.node = addr;
	req.objnum = MAIL_OBJECT;
	req.srcname = "DNMAIL";
	req.account = sender;
	req.user = acuser;
	req.password = acpass;
	s = dnc_connect(&req, 30000, &reason);
	if (!s) {
		fprintf(stderr, "dnmail: connect to %s failed: %s (%d)\n", dnc_ntoa(addr),
		        dnc_reason_text(reason), reason);
		return 1;
	}
	if (put(sender, (long)strlen(sender)) || put(user, (long)strlen(user))) goto lost;
	if (status("recipient")) { dnc_close(s); return 1; }
	if (put("", 1) || put(to, (long)strlen(to)) || put(subject, (long)strlen(subject))) goto lost;

	/* the text; without a header the line read above is its first line */
	have = !header && line[0];
	for (;;) {
		char *e;
		if (!have && !fgets(line, sizeof line, stdin)) break;
		have = 0;
		e = line + strlen(line);
		while (e > line && (e[-1] == '\n' || e[-1] == '\r')) *--e = 0;
		if (!line[0]) { line[0] = ' '; line[1] = 0; }   /* no empty records */
		if (put(line, (long)strlen(line))) goto lost;
	}
	if (put("", 1)) goto lost;
	if (status("message")) { dnc_close(s); return 1; }
	dnc_close(s);
	fprintf(stderr, "dnmail: delivered to %s\n", to);
	return 0;
lost:
	fprintf(stderr, "dnmail: link to %s lost\n", node);
	dnc_close(s);
	return 1;
}
