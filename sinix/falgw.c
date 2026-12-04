/*
 * falgw.c - worker gateway inside dnhost for FAL (DAP file access, DECnet
 * object 17, falsrv) and MAIL-11 (object 27, mailsrv): for every incoming
 * link a worker process is started. falsrv checks the access
 * control (user/password from the connect, or the default account), then
 * runs as that user and speaks DAP. dnhost only relays the NSP messages
 * over a bidirectional STREAMS pipe (framing as in dnipc.h).
 *
 * The connect is answered only after falsrv's verdict: accepted when the
 * login is good, rejected with 34 (access not permitted) otherwise; until
 * then the remote just has a connect acknowledge. The password goes to
 * falsrv through the pipe, never on a command line.
 *
 * Event driven like ctermgw/dnapi (dnenv_watch); output to falsrv is
 * queued non-blocking, falsrv's output is read only while few NSP segments
 * are unacknowledged (backpressure for large files).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dnenv.h"
#include "falgw.h"

#define MAXFS     8
#define FMAX      8192
#define PEND_MAX  8
#define OUTQ      65536
#define AUTH_TMO  15                /* s for falsrv to answer the login */

#define FR_AUTH 1
#define FR_DATA 2
#define FR_OK   3
#define FR_FAIL 4

/* one service: object, worker program, connect data for the accept */
struct svc {
	const char *tag;                /* log prefix */
	const char *argv0;
	char path[256];
	const unsigned char *acc;       /* accept connect data */
	int acclen;
};

/* MAIL-11: the configuration dnprogs vmsmaild answers with (protocol
   3.1, line mode) - VMS then sends the fields it expects */
static const unsigned char mail_acc[16] = { 3, 1, 0, 18, 0, 0, 0, 0,
                                            0xa0, 2, 0, 0, 1, 0, 0, 0 };
static struct svc FAL = { "fal", "falsrv", "", (const unsigned char *)0, 0 };
static struct svc MAILS = { "mail", "mailsrv", "", mail_acc, sizeof mail_acc };

struct fs {
	int used;
	struct svc *svc;
	struct dn_link *l;
	int fd;                         /* pipe to falsrv, -1 = none */
	int state;                      /* 0 login check, 1 running, 2 closing */
	time_t t0, close_t;
	char from[24], user[40];
	unsigned char in[FMAX + 3];
	unsigned inlen;
	unsigned char *out;
	unsigned outlen;
	const char *why;
};

static struct fs F[MAXFS];
static char g_default[40];
static int g_verbose;

static void fs_end(struct fs *f, const char *why, int disc)
{
	if (f->fd >= 0) {
		dnenv_unwatch(f->fd);
		close(f->fd);                       /* falsrv sees EOF and exits */
		f->fd = -1;
	}
	if (f->l) {
		dn_set_user(f->l, (void *)0);
		if (disc) dn_disconnect(f->l, 0, (const dn_u8 *)0, 0);
		f->l = (struct dn_link *)0;
	}
	if (f->state > 0)
		fprintf(stderr, "%s: session %d from %s (%s) closed: %s after %lds\n", f->svc->tag,
		        (int)(f - F), f->from, f->user, why, (long)(time((time_t *)0) - f->t0));
	free(f->out);
	memset(f, 0, sizeof *f);
	f->fd = -1;
}

static void fs_flush(struct fs *f)
{
	while (f->outlen > 0 && f->fd >= 0) {
		int w = (int)write(f->fd, f->out, f->outlen);
		if (w <= 0) {
			if (w < 0 && errno == EAGAIN) return;
			fs_end(f, "falsrv gone", 1);
			return;
		}
		memmove(f->out, f->out + w, f->outlen - (unsigned)w);
		f->outlen -= (unsigned)w;
	}
}

static void fs_send(struct fs *f, int type, const unsigned char *p, unsigned n)
{
	if (f->fd < 0) return;
	if (n > FMAX) n = FMAX;
	if (f->outlen + n + 3 > OUTQ) { fs_end(f, "falsrv does not read", 1); return; }
	if (!f->out && !(f->out = malloc(OUTQ))) { fs_end(f, "no memory", 1); return; }
	f->out[f->outlen] = (unsigned char)(n & 0xff);
	f->out[f->outlen + 1] = (unsigned char)(n >> 8);
	f->out[f->outlen + 2] = (unsigned char)type;
	if (n) memcpy(f->out + f->outlen + 3, p, n);
	f->outlen += n + 3;
	fs_flush(f);
}

/* a frame from falsrv */
static void fs_frame(struct fs *f, int type, const unsigned char *p, unsigned n)
{
	if (f->state == 0) {
		if (type == FR_OK) {
			unsigned k = n < sizeof f->user - 1 ? n : sizeof f->user - 1;
			memcpy(f->user, p, k); f->user[k] = 0;
			f->state = 1;
			dn_accept(f->l, f->svc->acc, (unsigned)f->svc->acclen);
			fprintf(stderr, "%s: session %d from %s accepted (%s)\n", f->svc->tag, (int)(f - F),
			        f->from, f->user);
		} else {
			fprintf(stderr, "%s: connect from %s rejected (login)\n", f->svc->tag, f->from);
			dn_reject(f->l, 34, (const dn_u8 *)0, 0);     /* access not permitted */
			f->l = (struct dn_link *)0;
			fs_end(f, "login failed", 0);
		}
		return;
	}
	if (type == FR_DATA && f->l)
		dn_send(f->l, p, n);
}

static int fs_want(void *u)
{
	struct fs *f = (struct fs *)u;
	if (!f->used || f->fd < 0 || f->state == 2) return 0;
	if (f->state == 1 && f->l && dn_pending(f->l) >= PEND_MAX) return 0;
	return 1;
}

static void fs_ready(void *u)
{
	struct fs *f = (struct fs *)u;
	int r;

	if (!f->used || f->fd < 0) return;
	r = (int)read(f->fd, f->in + f->inlen, sizeof f->in - f->inlen);
	if (r <= 0) {
		if (r < 0 && errno == EAGAIN) return;
		if (f->state == 0) {                /* died before answering */
			if (f->l) dn_reject(f->l, 34, (const dn_u8 *)0, 0);
			f->l = (struct dn_link *)0;
			fs_end(f, "falsrv failed", 0);
			return;
		}
		/* falsrv ended: disconnect once our data is acknowledged */
		dnenv_unwatch(f->fd);
		close(f->fd);
		f->fd = -1;
		f->state = 2;
		f->why = "falsrv ended";
		f->close_t = time((time_t *)0);
		return;
	}
	f->inlen += (unsigned)r;
	while (f->used && f->inlen >= 3) {
		unsigned n = f->in[0] | (f->in[1] << 8);
		if (n > FMAX) { fs_end(f, "bad frame from falsrv", 1); return; }
		if (f->inlen < n + 3) break;
		fs_frame(f, f->in[2], f->in + 3, n);
		if (!f->used) return;
		memmove(f->in, f->in + n + 3, f->inlen - n - 3);
		f->inlen -= n + 3;
	}
}

/* ---------------- NSP objects 17 and 27 ---------------- */

static void svc_connect(struct dn_link *l, const struct dn_conninfo *ci, struct svc *sv)
{
	struct fs *f = (struct fs *)0;
	int i, p[2], fl;
	unsigned char auth[200];
	unsigned n = 0;
	size_t k;

	for (i = 0; i < MAXFS; i++)
		if (!F[i].used) { f = &F[i]; break; }
	if (!f || pipe(p) < 0) {
		fprintf(stderr, "%s: connect from %s rejected: no free session\n", sv->tag, dn_ntoa(ci->node));
		dn_reject(l, 1, (const dn_u8 *)0, 0);
		return;
	}
	memset(f, 0, sizeof *f);
	f->used = 1;
	f->svc = sv;
	f->l = l;
	f->fd = p[0];
	f->t0 = time((time_t *)0);
	strcpy(f->from, dn_ntoa(ci->node));
	strncpy(f->user, ci->user[0] ? ci->user : "-", sizeof f->user - 1);

	switch (fork()) {
	case -1:
		close(p[0]); close(p[1]);
		f->fd = -1;
		dn_reject(l, 1, (const dn_u8 *)0, 0);
		f->l = (struct dn_link *)0;
		fs_end(f, "fork failed", 0);
		return;
	case 0: {                               /* child: worker on fd 0 */
		int fd;
		dup2(p[1], 0);
		for (fd = 3; fd < 64; fd++) close(fd);   /* not the DLPI stream etc. */
		setsid();
		signal(SIGPIPE, SIG_DFL);       /* dnhost ignores it */
		if (g_verbose > 2) execl(sv->path, sv->argv0, "-v", (char *)0);
		else execl(sv->path, sv->argv0, (char *)0);
		_exit(127);
	}
	}
	close(p[1]);
	fl = fcntl(f->fd, F_GETFL, 0);
	if (fl >= 0) fcntl(f->fd, F_SETFL, fl | O_NONBLOCK);
	if (dnenv_watch(f->fd, fs_want, fs_ready, f) < 0) {
		dn_reject(l, 1, (const dn_u8 *)0, 0);
		f->l = (struct dn_link *)0;
		fs_end(f, "no watch slot", 0);
		return;
	}
	dn_set_user(l, f);
	/* AUTH: user\0password\0default\0node\0, for mailsrv also the remote
	   task name\0 - the answer decides accept/reject (mailsrv: OK at once) */
	k = strlen(ci->user); memcpy(auth + n, ci->user, k); n += (unsigned)k; auth[n++] = 0;
	k = strlen(ci->password); memcpy(auth + n, ci->password, k); n += (unsigned)k; auth[n++] = 0;
	k = strlen(g_default); memcpy(auth + n, g_default, k); n += (unsigned)k; auth[n++] = 0;
	k = strlen(f->from); memcpy(auth + n, f->from, k); n += (unsigned)k; auth[n++] = 0;
	if (sv == &MAILS) {
		k = strlen(ci->srcname); memcpy(auth + n, ci->srcname, k); n += (unsigned)k; auth[n++] = 0;
	}
	fs_send(f, FR_AUTH, auth, n);
	memset(auth, 0, sizeof auth);
	if (sv == &FAL)
		fprintf(stderr, "fal: connect from %s user %s: checking login\n", f->from,
		        ci->user[0] ? ci->user : "(none)");
}

static void fal_connect(struct dn_link *l, const struct dn_conninfo *ci) { svc_connect(l, ci, &FAL); }
static void mail_connect(struct dn_link *l, const struct dn_conninfo *ci) { svc_connect(l, ci, &MAILS); }

static void fal_data(struct dn_link *l, const dn_u8 *buf, unsigned len)
{
	struct fs *f = (struct fs *)dn_get_user(l);
	if (f && f->used && f->state == 1)
		fs_send(f, FR_DATA, buf, len);
}

static void fal_disconnect(struct dn_link *l, dn_u16 reason)
{
	struct fs *f = (struct fs *)dn_get_user(l);
	(void)reason;
	if (f && f->used) {
		f->l = (struct dn_link *)0;
		fs_end(f, f->state == 2 ? f->why : "remote disconnected", 0);
	}
}

static struct dn_object fal_obj = {
	17, "FAL", fal_connect, fal_data, fal_disconnect, 0, 0
};
static struct dn_object mail_obj = {
	27, "MAIL", mail_connect, fal_data, fal_disconnect, 0, 0
};
static int g_init;

static void gw_setup(int verbose)
{
	int i;
	if (g_init) return;
	for (i = 0; i < MAXFS; i++) F[i].fd = -1;
	g_verbose = verbose;
	signal(SIGCHLD, SIG_IGN);               /* SVR4: children are reaped */
	g_init = 1;
}

int mailgw_init(const char *mailsrv, int verbose)
{
	gw_setup(verbose);
	strncpy(MAILS.path, mailsrv, sizeof MAILS.path - 1);
	if (dn_register_object(&mail_obj)) {
		fprintf(stderr, "mail: object 27 already taken\n");
		return -1;
	}
	fprintf(stderr, "mail: MAIL-11 receiver (object 27) via %s\n", MAILS.path);
	return 0;
}

int falgw_init(const char *falsrv, const char *defuser, int verbose)
{
	gw_setup(verbose);
	strncpy(FAL.path, falsrv, sizeof FAL.path - 1);
	if (defuser) strncpy(g_default, defuser, sizeof g_default - 1);
	if (dn_register_object(&fal_obj)) {
		fprintf(stderr, "fal: object 17 already taken\n");
		return -1;
	}
	fprintf(stderr, "fal: file access (object 17) via %s, default account %s\n",
	        FAL.path, g_default[0] ? g_default : "none");
	return 0;
}

void falgw_poll(void)
{
	int i;
	time_t now = time((time_t *)0);
	for (i = 0; i < MAXFS; i++) {
		struct fs *f = &F[i];
		if (!f->used) continue;
		if (f->outlen) fs_flush(f);
		if (!f->used) continue;
		if (f->state == 0 && now - f->t0 > AUTH_TMO) {
			if (f->l) dn_reject(f->l, 38, (const dn_u8 *)0, 0);
			f->l = (struct dn_link *)0;
			fs_end(f, "login check timed out", 0);
		} else if (f->state == 2 && (!f->l || dn_pending(f->l) == 0 || now - f->close_t >= 5))
			fs_end(f, f->why, 1);
	}
}
