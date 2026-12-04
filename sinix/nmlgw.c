/*
 * nmlgw.c - NML server (Network Management Listener, object 19) inside
 * dnhost: answers NICE "read information" from VMS NCP, e.g.
 *
 *   NCP> TELL PCD5T SHOW EXECUTOR [STATUS|CHARACTERISTICS]
 *   NCP> TELL PCD5T SHOW KNOWN|ACTIVE|ADJACENT NODES
 *   NCP> TELL PCD5T SHOW NODE MYVAX
 *   NCP> TELL PCD5T SHOW KNOWN CIRCUITS|LINES [...]
 *   NCP> TELL PCD5T SHOW KNOWN LINKS / SHOW KNOWN OBJECTS   (VMS-specific)
 *
 * Read only: change parameter / zero counters are refused with
 * "privilege violation", everything else with "unrecognized function".
 * It runs in dnhost (not as a worker) because only dnhost knows the links,
 * the designated router and the on-Ethernet cache.
 *
 * Message layout per DECnet Network Management Functional Specification
 * 4.0; parameter numbers and encodings as a real VMS node
 * sends them, captured with a raw NICE probe. Response: 02 (more
 * follows), one 01-message per entity, 80 (done). Node names from
 * /etc/decnet.nodes and the LAT node cache (DECnet MAC -> address).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <sys/types.h>
#include <sys/utsname.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dnenv.h"
#include "nmlgw.h"

#ifndef DNL_VERSION
#define DNL_VERSION "2"
#endif

#define NML_OBJ   19
#define MAXND     1100

/* NICE function codes and return codes */
#define F_READ    20
#define F_CHANGE  19
#define F_ZERO    21
#define F_SYSSPEC 22
#define RC_MORE   2
#define RC_OK     1
#define RC_DONE   0x80
#define RC_UNREC  (-1)
#define RC_FORMAT (-2)
#define RC_PRIV   (-3)
#define RC_COMP   (-8)

/* entity types and information types */
#define E_NODE    0
#define E_LINE    1
#define E_CIRCUIT 3
#define I_SUMMARY 0
#define I_STATUS  1
#define I_CHAR    2
#define I_COUNTERS 3

static char g_name[8], g_circ[20], g_ident[40];
static int g_verbose;

/* ---- node name database: /etc/decnet.nodes + LAT node cache ---- */

struct nd { dn_u16 a; char n[7]; };
static struct nd db[MAXND];
static int ndb;

static void up(char *p) { for (; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32; }

static int db_find(dn_u16 a)
{
	int i;
	for (i = 0; i < ndb; i++) if (db[i].a == a) return i;
	return -1;
}

static void db_add(dn_u16 a, const char *n)
{
	if (!a || db_find(a) >= 0 || ndb >= MAXND) return;
	db[ndb].a = a;
	strncpy(db[ndb].n, n, 6); db[ndb].n[6] = 0;
	up(db[ndb].n);
	ndb++;
}

static void db_load(void)
{
	char line[256], n1[64], n2[64], *p, *q;
	FILE *f;
	dn_u16 a;
	ndb = 0;
	if ((f = fopen("/etc/decnet.nodes", "r")) != 0) {
		while (fgets(line, sizeof line, f))
			if (line[0] != '#' && sscanf(line, "%63s %63s", n1, n2) == 2 && dn_aton(n2, &a) == 0)
				db_add(a, n1);
		fclose(f);
	}
	if ((f = fopen("/var/decnet/nodecache", "r")) != 0) {
		while (fgets(line, sizeof line, f)) {
			unsigned m[6];
			if (line[0] == '#' || !(p = strchr(line, ';')) || !(q = strchr(p + 1, ';'))) continue;
			*q = 0;
			if (sscanf(q + 1, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6 &&
			    m[0] == 0xaa && m[1] == 0 && m[2] == 4 && m[3] == 0 && strlen(p + 1) <= 6)
				db_add((dn_u16)(m[4] | (m[5] << 8)), p + 1);
		}
		fclose(f);
	}
}

static const char *nname(dn_u16 a)
{
	int i;
	if (a == dn_address()) return g_name;
	return (i = db_find(a)) >= 0 ? db[i].n : "";
}

static int db_byname(const char *s, dn_u16 *out)
{
	char n[8];
	int i;
	strncpy(n, s, 7); n[7] = 0; up(n);
	if (g_name[0] && !strcmp(n, g_name)) { *out = dn_address(); return 0; }
	for (i = 0; i < ndb; i++) if (!strcmp(db[i].n, n)) { *out = db[i].a; return 0; }
	return -1;
}

/* ---- response builder ---- */

static unsigned char ob[1200];
static unsigned on;

static void b1(int v) { if (on < sizeof ob) ob[on++] = (unsigned char)v; }
static void b2(unsigned v) { b1((int)(v & 0xff)); b1((int)((v >> 8) & 0xff)); }
static void bimg(const char *s, unsigned n)
{
	if (n > 255) n = 255;
	b1((int)n);
	if (on + n <= sizeof ob) { memcpy(ob + on, s, n); on += n; }
}
static void bstr(const char *s) { bimg(s, (unsigned)strlen(s)); }

static void p_c1(unsigned t, int v)  { b2(t); b1(0x81); b1(v); }
static void p_du1(unsigned t, int v) { b2(t); b1(0x01); b1(v); }
static void p_du2(unsigned t, unsigned v) { b2(t); b1(0x02); b2(v); }
static void p_ai(unsigned t, const char *s) { b2(t); b1(0x40); bstr(s); }
static void p_hex(unsigned t, const unsigned char *p, unsigned n) { b2(t); b1(0x20); bimg((const char *)p, n); }
static void p_ver(unsigned t, int a, int b, int c)
{
	b2(t); b1(0xc3); b1(1); b1(a); b1(1); b1(b); b1(1); b1(c);
}
static void p_node(unsigned t, dn_u16 a)        /* CM-2: DU-2 address, AI name */
{
	b2(t); b1(0xc2); b1(0x02); b2(a); b1(0x40); bstr(nname(a));
}

/* counters: data id = 0x8000 | width << 13 | type (width 1/2/3 = 8/16/32
   bit), then the value, no data type byte - as VMS sends them */
static void c16(unsigned t, unsigned long v) { b2(0xc000 | t); b2(v > 0xffffUL ? 0xffffU : (unsigned)v); }
static void c32(unsigned t, unsigned long v) { b2(0xe000 | t); b2((unsigned)(v & 0xffff)); b2((unsigned)(v >> 16)); }

static void node_counters(dn_u16 a, int exec)
{
	struct dn_nodecnt c;
	if (dn_node_counters(exec ? 0 : a, &c)) return;
	c16(0, (dn_now_ms() - c.since) / 1000);   /* seconds since last zeroed */
	c32(600, c.ubr);                        /* user bytes received */
	c32(601, c.ubs);                        /* user bytes sent */
	c32(610, c.umr);                        /* user messages received */
	c32(611, c.ums);                        /* user messages sent */
	c16(620, c.cr);                         /* connects received */
	c16(621, c.cs);                         /* connects sent */
	c16(630, c.rto);                        /* response timeouts */
	c16(640, c.cre);                        /* received connect resource errors */
	if (exec) c16(700, dn_max_links_active());   /* maximum logical links active */
}

static void frame_counters(int line)
{
	struct dnenv_counters c;
	if (line) dnenv_get_counters(&c); else dnenv_get_circuit_counters(&c);
	c16(0, (unsigned long)(time((time_t *)0) - c.since));
	if (!line) {
		c32(800, c.rx_frames);              /* terminating packets received */
		c32(801, c.tx_frames);              /* originating packets sent */
	}
	c32(1000, c.rx_bytes);                  /* bytes received */
	c32(1001, c.tx_bytes);                  /* bytes sent */
	if (line) c32(1002, c.mc_bytes);        /* multicast bytes received */
	c32(1010, c.rx_frames);                 /* data blocks received */
	c32(1011, c.tx_frames);                 /* data blocks sent */
	if (line) c32(1012, c.mc_frames);       /* multicast blocks received */
}

static void begin(void) { on = 0; b1(RC_OK); b2(0xffff); b1(0); }
static void out(struct dn_link *l) { dn_send(l, ob, on); }
static void rcode(struct dn_link *l, int rc, unsigned detail)
{
	unsigned char m[4];
	m[0] = (unsigned char)rc; m[1] = (unsigned char)(detail & 0xff);
	m[2] = (unsigned char)(detail >> 8); m[3] = 0;
	dn_send(l, m, rc == RC_DONE ? 1 : 4);
}

/* ---- nodes ---- */

static dn_u16 eth[64];
static int neth;

static int on_ether(dn_u16 a)
{
	int i;
	for (i = 0; i < neth; i++) if (eth[i] == a) return 1;
	return 0;
}

static int reachable(dn_u16 a)
{
	dn_u16 r = dn_designated_router();
	return a == r || on_ether(a) || dn_link_count(a) > 0;
}

static void node_entry(struct dn_link *l, dn_u16 a, int info, int perm)
{
	const char *n = nname(a);
	int exec = a == dn_address(), links;
	dn_u16 r = dn_designated_router();
	unsigned char mac[6];

	begin();
	b2(a);
	b1((int)(strlen(n) | (exec ? 0x80 : 0)));
	if (on + strlen(n) <= sizeof ob) { memcpy(ob + on, n, strlen(n)); on += (unsigned)strlen(n); }
	if (exec) {
		switch (info) {
		case I_SUMMARY:
			if (!perm) p_c1(0, 0);
			p_ai(100, g_ident);
			break;
		case I_STATUS:
			if (!perm) {
				p_c1(0, 0);
				dn_node_mac(mac, a);
				p_hex(10, mac, 6);
			}
			break;
		case I_CHAR:
			p_ai(100, g_ident);
			p_ver(101, 4, 0, 0);
			p_du2(710, DN_MAXLINKS);
			p_ver(900, 2, 0, 0);
			p_c1(901, 5);               /* nonrouting IV */
			p_du2(931, DN_BLKSIZE);
			break;
		case I_COUNTERS:
			if (!perm) node_counters(a, 1);
			break;
		}
	} else if (!perm && info == I_COUNTERS) {
		node_counters(a, 0);
	} else if (!perm && (info == I_SUMMARY || info == I_STATUS) && reachable(a)) {
		p_c1(0, 4);                         /* reachable */
		if ((links = dn_link_count(a)) > 0) p_du2(600, (unsigned)links);
		p_ai(822, g_circ);
		p_node(830, on_ether(a) || a == r || !r ? a : r);
	}
	out(l);
}

static int cmp16(const void *x, const void *y)
{
	return (int)*(const dn_u16 *)x - (int)*(const dn_u16 *)y;
}

static void nodes(struct dn_link *l, int info, int perm, int which)
{
	static dn_u16 set[MAXND + 100];
	struct dn_linkinfo li[DN_MAXLINKS];
	int n = 0, i, k;
	dn_u16 me = dn_address(), r = dn_designated_router();

	if (which != 0xfc) node_entry(l, me, info, perm);
	if (which == 0xfc) {                    /* ADJACENT: the router (endnode) */
		if (r) set[n++] = r;
		else for (i = 0; i < neth; i++) set[n++] = eth[i];
	} else {
		if (!perm) {
			if (r) set[n++] = r;
			for (i = 0; i < neth; i++) set[n++] = eth[i];
			k = dn_links(li, DN_MAXLINKS);
			for (i = 0; i < k; i++) set[n++] = li[i].node;
		}
		if (which == 0xff)
			for (i = 0; i < ndb && n < MAXND + 90; i++) set[n++] = db[i].a;
	}
	qsort(set, (size_t)n, sizeof set[0], cmp16);
	for (i = 0; i < n; i++) {
		if (set[i] == me || (i && set[i] == set[i - 1])) continue;
		if (which == 0xfe && !reachable(set[i])) continue;
		node_entry(l, set[i], info, perm);
	}
}

/* ---- circuit / line (the one Ethernet interface) ---- */

static void circuit_entry(struct dn_link *l, int info)
{
	dn_u16 r = dn_designated_router();
	begin();
	bstr(g_circ);
	if (info == I_COUNTERS) { frame_counters(0); out(l); return; }
	p_c1(0, 0);                             /* on */
	switch (info) {
	case I_SUMMARY:
		if (r) p_node(800, r);
		break;
	case I_STATUS:
		if (r) p_node(800, r);
		p_du2(810, DN_BLKSIZE);
		break;
	case I_CHAR:
		if (r) p_node(801, r);
		p_du2(906, 15);                     /* hello timer (core: 15 s) */
		p_c1(1112, 6);                      /* Ethernet */
		break;
	}
	out(l);
}

static void line_entry(struct dn_link *l, int info)
{
	unsigned char mac[6];
	begin();
	bstr(g_circ);
	if (info == I_COUNTERS) { frame_counters(1); out(l); return; }
	p_c1(0, 0);
	if (info == I_CHAR) {
		p_c1(1110, 0);                      /* controller normal */
		p_c1(1112, 6);                      /* protocol Ethernet */
		dnenv_mac(mac);
		p_hex(1160, mac, 6);                /* hardware address */
	}
	out(l);
}

static int name_is_circ(const unsigned char *p, int n)
{
	const char *c = g_circ;             /* WD-0 also matches WD0 */
	int i;
	for (i = 0; i < n; i++) {
		int ch = p[i];
		if (ch >= 'a' && ch <= 'z') ch -= 32;
		if (*c == '-' && ch != '-') c++;
		if (ch != *c) return 0;
		c++;
	}
	return *c == 0;
}

/* ---- VMS-specific: links and objects ---- */

static void links_list(struct dn_link *l)
{
	struct dn_linkinfo li[DN_MAXLINKS];
	char buf[24];
	int i, n = dn_links(li, DN_MAXLINKS);
	for (i = 0; i < n; i++) {
		begin();
		b1(0); b2(li[i].locaddr);
		p_node(102, li[i].node);
		p_du2(120, li[i].remaddr);
		if (li[i].objname && li[i].objname[0]) p_ai(131, li[i].objname);
		else { sprintf(buf, "OBJ_%d", li[i].objnum); p_ai(131, buf); }
		out(l);
	}
}

static void objects_list(struct dn_link *l)
{
	struct dn_object *o;
	char buf[24];
	int i;
	for (i = 0; i < 64; i++) {
		if (!(o = dn_object_at(i))) continue;
		begin();
		if (o->name && o->name[0]) bstr(o->name);
		else { sprintf(buf, "OBJ_%d", o->number); bstr(buf); }
		p_du1(513, o->number);
		out(l);
	}
}

/* ---- request dispatch ---- */

static void request(struct dn_link *l, const dn_u8 *m, unsigned len)
{
	int ent, info, perm, f;
	dn_u16 a;

	if (g_verbose > 1) {
		unsigned i;
		fprintf(stderr, "nml: request");
		for (i = 0; i < len && i < 24; i++) fprintf(stderr, " %02x", m[i]);
		fprintf(stderr, "\n");
	}
	if (len < 1) { rcode(l, RC_FORMAT, 0); return; }
	if (m[0] == F_CHANGE || m[0] == F_ZERO) { rcode(l, RC_PRIV, 0); return; }
	db_load();
	neth = dn_onether(eth, 64);

	if (m[0] == F_SYSSPEC) {                /* 16 04 14 <opt> <entity> (VMS) */
		if (len < 4 || m[1] != 4) { rcode(l, RC_UNREC, 0); return; }
		ent = m[3] & 0x7f;
		if (ent != 7 && ent != 4) { rcode(l, RC_UNREC, 0); return; }
		rcode(l, RC_MORE, 0xffff);
		if (ent == 7) links_list(l); else objects_list(l);
		rcode(l, RC_DONE, 0);
		return;
	}
	if (m[0] != F_READ || len < 3) { rcode(l, len < 3 && m[0] == F_READ ? RC_FORMAT : RC_UNREC, 0); return; }

	perm = (m[1] & 0x80) != 0;
	info = (m[1] >> 4) & 7;
	ent = m[1] & 7;
	f = m[2];

	if (ent == E_NODE) {
		if (f == 0xff || f == 0xfe || f == 0xfc) {
			rcode(l, RC_MORE, 0xffff);
			nodes(l, info, perm, f);
			rcode(l, RC_DONE, 0);
			return;
		}
		if (f == 0) {                       /* by address, 0 = executor */
			if (len < 5) { rcode(l, RC_FORMAT, 0); return; }
			a = (dn_u16)(m[3] | (m[4] << 8));
			if (!a) a = dn_address();
		} else if (f >= 1 && f <= 6 && len >= 3u + f) {
			char n[8];
			memcpy(n, m + 3, (size_t)f); n[f] = 0;
			if (db_byname(n, &a)) { rcode(l, RC_COMP, E_NODE); return; }
		} else {
			rcode(l, f < 0x80 ? RC_FORMAT : RC_UNREC, 0);
			return;
		}
		rcode(l, RC_MORE, 0xffff);
		node_entry(l, a, info, perm);
		rcode(l, RC_DONE, 0);
		return;
	}
	if (ent == E_CIRCUIT || ent == E_LINE) {
		if (!(f == 0xff || f == 0xfe || (f < 0x80 && len >= 3u + f && name_is_circ(m + 3, f)))) {
			rcode(l, RC_COMP, (unsigned)ent);
			return;
		}
		rcode(l, RC_MORE, 0xffff);
		if (ent == E_CIRCUIT) circuit_entry(l, info); else line_entry(l, info);
		rcode(l, RC_DONE, 0);
		return;
	}
	rcode(l, RC_UNREC, 0);
}

static const dn_u8 nice_version[3] = { 4, 0, 0 };

static void nml_connect(struct dn_link *l, const struct dn_conninfo *ci)
{
	if (g_verbose)
		fprintf(stderr, "nml: connect from %s\n", dn_ntoa(ci->node));
	dn_accept(l, nice_version, 3);
}

static void nml_data(struct dn_link *l, const dn_u8 *buf, unsigned len)
{
	request(l, buf, len);
}

static void nml_disconnect(struct dn_link *l, dn_u16 reason)
{
	(void)l; (void)reason;
}

static struct dn_object nml_obj = {
	NML_OBJ, "NML", nml_connect, nml_data, nml_disconnect, 0, 0
};

int nmlgw_init(const char *nodename, const char *ifname, int verbose)
{
	struct utsname u;
	const char *b;
	char *p;
	int i;

	g_verbose = verbose;
	g_name[0] = 0;
	if (nodename) { strncpy(g_name, nodename, 6); g_name[6] = 0; up(g_name); }

	/* circuit name VMS-style from the interface: wd0 -> WD-0 */
	b = ifname ? ifname : "wd0";
	if ((p = strrchr(b, '/')) != 0) b = p + 1;
	for (i = 0, p = g_circ; b[i] && p < g_circ + sizeof g_circ - 3; i++) {
		if (b[i] >= '0' && b[i] <= '9' && i && !(b[i - 1] >= '0' && b[i - 1] <= '9')) *p++ = '-';
		*p++ = (char)(b[i] >= 'a' && b[i] <= 'z' ? b[i] - 32 : b[i]);
	}
	*p = 0;

	/* AI-32: "ReliantUNIX-N" is too long, "Reliant" just fits */
	if (uname(&u) >= 0 && !strncmp(u.sysname, "Reliant", 7))
		sprintf(g_ident, "DECnetLAT V%.10s Reliant V%.6s", DNL_VERSION, u.release);
	else if (uname(&u) >= 0)
		sprintf(g_ident, "DECnetLAT V%.10s %.10s V%.6s", DNL_VERSION, u.sysname, u.release);
	else
		sprintf(g_ident, "DECnetLAT V%.10s", DNL_VERSION);
	g_ident[32] = 0;                        /* AI-32 */

	if (dn_register_object(&nml_obj)) {
		fprintf(stderr, "nml: object 19 already taken\n");
		return -1;
	}
	fprintf(stderr, "nml: network management listener (object 19), node %s, circuit %s\n",
	        g_name[0] ? g_name : "(no name)", g_circ);
	return 0;
}
