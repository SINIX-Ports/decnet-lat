# dnlkey.sh - Pruefung der DECnetLAT-Lizenzschluessel (Lizenz-Experiment)
#
# Shell-Funktionen fuer SVR4-sh, gebraucht von DECnetREG (request,
# postinstall, sbin/dnlkey) und vom request-Script der Lizenz-Variante von
# DECnetLAT. Der Build haengt sie vorne an diese Scripts an.
#
# Toy-RSA: ein Schluessel enthaelt die Signatur s ueber
#   m = H("DNL|<Version>|<LIZENZNEHMER>")   (Polynom-Hash, Basis 257, mod n)
# und ist gueltig, wenn s^e mod n == m. Hier stehen nur n und e (oeffentlich);
# den privaten Exponenten zum Signieren hat nur der Herausgeber
# (tools/dnlkeygen.py). DEMONSTRATION, KEIN SCHUTZ: n hat 120 Bit.
#
# Regel: Ein Schluessel gilt AB seiner Version (1.1er-Schluessel laeuft mit
# 1.5, ein 1.5er nicht mit 1.3) - siehe dnl_ver_ok. Verglichen wird
# Major*100+Minor; die Patch-Stelle (2.03.yy) zaehlt nicht.
#
# Formate: DNL<M><m>-...  (alt, Version M.m, 29 Zeichen ohne Trenner)
#          DNL<M><mm>-... (neu, Version M.mm, 30 Zeichen), signiert wird
#          jeweils "DNL|<M>.<m bzw. mm>|<LIZENZNEHMER>".
#
# SPDX-License-Identifier: GPL-2.0-or-later

DNL_N=879989227005240825418066586838242147
DNL_E=65537

# dnl_norm <text> -> Grossschrift, Mehrfach-Leerzeichen zu einem, ohne Rand
dnl_norm() {
	echo "$1" | tr '[a-z]' '[A-Z]' | sed 's/  */ /g;s/^ //;s/ $//'
}

# dnl_lic_ok <normalisiert> -> 0 wenn 1-40 Zeichen aus A-Z 0-9 Leerz. , - .
dnl_lic_ok() {
	dl=`expr "X$1" : 'X.*'`
	dl=`expr $dl - 1`
	dn=`expr "X$1" : 'X[A-Z0-9 ,.-]*$'`
	dn=`expr $dn - 1`
	[ $dl -ge 1 -a $dl -le 40 -a $dn -eq $dl ]
}

# dnl_check <lizenznehmer> <schluessel>
#   -> 0 wenn die Signatur passt; setzt DNL_KVER (z.B. 1.5), sonst leer
dnl_check() {
	DNL_KVER=
	dlic=`dnl_norm "$1"`
	dnl_lic_ok "$dlic" || return 1
	dk=`echo "$2" | tr '[a-z]' '[A-Z]' | tr -d ' -'`
	# Laenge entscheidet: 29 = alt (2 Versionsziffern), 30 = neu (3)
	dkl=`expr "X$dk" : 'X.*'`
	dkl=`expr $dkl - 1`
	case $dkl in
	29) dkv=`expr "X$dk" : 'XDNL\([0-9][0-9]\)[0-9A-Z]*$'` || return 1
	    dsig=`expr "X$dk" : 'XDNL[0-9][0-9]\([0-9A-Z]*\)$'` ;;
	30) dkv=`expr "X$dk" : 'XDNL\([0-9][0-9][0-9]\)[0-9A-Z]*$'` || return 1
	    dsig=`expr "X$dk" : 'XDNL[0-9][0-9][0-9]\([0-9A-Z]*\)$'` ;;
	*)  return 1 ;;
	esac
	[ `expr "X$dsig" : 'X.*'` -eq 25 ] || return 1
	dmaj=`expr "$dkv" : '\(.\)'`
	dmin=`expr "$dkv" : '.\(.*\)'`
	# Signatur-Ziffern -> bc-Anweisungen (Crockford: O=0, I/L=1)
	dsl=`echo "$dsig" | awk '{
		a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; s = $0
		gsub(/O/, "0", s); gsub(/[IL]/, "1", s)
		for (i = 1; i <= length(s); i++) {
			v = index(a, substr(s, i, 1))
			if (v == 0) { print "BAD"; exit }
			print "s = s * 32 + " (v - 1)
		}
	}'`
	case "$dsl" in *BAD*) return 1 ;; esac
	# Nachricht -> bc-Anweisungen (Code = Position im Zeichenvorrat)
	dml=`echo "DNL|$dmaj.$dmin|$dlic" | awk '{
		a = " ,-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ|"
		for (i = 1; i <= length($0); i++)
			print "m = m * 257 + " index(a, substr($0, i, 1))
	}'`
	dr=`bc <<EOF
define p(b, e, q) {
	auto r
	r = 1
	while (e > 0) {
		if (e % 2 == 1) r = (r * b) % q
		b = (b * b) % q
		e = e / 2
	}
	return (r)
}
n = $DNL_N
s = 0
$dsl
m = 0
$dml
m = m % n
x = 0
if (s < n) { if (p(s, $DNL_E, n) == m) x = 1 }
x
quit
EOF
`
	[ "$dr" = 1 ] || return 1
	DNL_KVER=$dmaj.$dmin
	return 0
}

# dnl_ver_ok <schluessel-version> <paket-version>
#   -> 0 wenn der Schluessel fuer das Paket gilt (Schluessel <= Paket);
#   Versionen M.m, M.mm oder M.mm.pp, verglichen als M*100+m
dnl_ver_ok() {
	dkm=`expr "$1" : '\([0-9]*\)'`
	dkn=`expr "$1" : '[0-9]*\.\([0-9]*\)'`
	dpm=`expr "$2" : '\([0-9]*\)'`
	dpn=`expr "$2" : '[0-9]*\.\([0-9]*\)'`
	[ `expr $dkm \* 100 + $dkn` -le `expr $dpm \* 100 + $dpn` ]
}
