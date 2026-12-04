# Makefile - DECnet Phase IV endnode + LAT client/gateway/cache for SINIX /
# Reliant UNIX. Baut mit dem nativen SINIX-cc (SCDE) ODER gcc. Plain SVR4-make
# genuegt (keine Rekursion). compat.c liefert vsnprintf()/snprintf(), die das
# SINIX-5.42-libc nicht hat.
#
# Ziele:
#   dnhost     - DECnet-Phase-IV-Endnode (MIRROR, CTERM-Host/SET HOST, FAL),
#                setzt Stations-MAC via DLPI
#   falsrv     - FAL/DAP-Server, von dnhost je Sitzung gestartet
#   mailsrv    - MAIL-11-Empfaenger (VMS-Mail), von dnhost je Sitzung gestartet
#   dnmail     - VMS-Mail versenden (MAIL-11), auch fuer /etc/mail/mailsurr
#   dnmop      - MOP: SYSTEM ID, Zaehler, Loopback, Stations-Inventur
#   dnlogin    - CTERM-Terminal (SET HOST-Gegenstueck) ueber den laufenden dnhost
#   dnfal      - DAP-Dateizugriff: dndir, dntype, dncopy, dndel, dnren (Links)
#   dnnodes    - Knotendatenbank eines anderen Knotens lesen (NML)
#   latcli     - LAT-Terminal-Client ueber DLPI (liest den Node-Cache)
#   latgwd     - LAT->Telnet-Gateway-Daemon (braucht -lsocket -lnsl)
#   latcached  - LAT-Node-Cache-Daemon (pflegt /var/decnet/nodecache)
#   latcview   - VT100-Vollbild-Betrachter fuer den Node-Cache
#   dlpiprobe  - DLPI-Faehigkeits-Probe (Diagnose)
#   mcprobe    - LAT-Multicast-Empfangsprobe (Diagnose)
#
# Hinweis: nativen cc NICHT mit -O bauen (SCDE-Codegen-Bug) -> CFLAGS leer
# lassen oder CC=gcc verwenden.

CC     = cc
CFLAGS =

all: dnhost falsrv mailsrv dnmail dnmop dnlogin dnfal dnnodes latcli latgwd latcached latcview dlpiprobe mcprobe

dnhost: core/nsp.c core/routing.c core/mirror.c sinix/dnenv.c sinix/dnhost.c sinix/compat.c \
	    sinix/ctermgw.c cterm/ctermh.c sinix/dnapi.c sinix/falgw.c sinix/nmlgw.c sinix/mop.c sinix/mopload.c sinix/mopimg.c
	$(CC) $(CFLAGS) -DDNL_VERSION=\"$(VERSION)\" core/nsp.c core/routing.c core/mirror.c \
	    sinix/dnenv.c sinix/dnhost.c sinix/ctermgw.c cterm/ctermh.c \
	    sinix/dnapi.c sinix/falgw.c sinix/nmlgw.c sinix/mop.c sinix/mopload.c sinix/mopimg.c sinix/compat.c -o dnhost -lsocket -lnsl

# FAL-Server: von dnhost je Sitzung gestartet (prueft Login, wird zum User)
falsrv: sinix/falsrv.c
	$(CC) $(CFLAGS) sinix/falsrv.c -o falsrv

# MAIL-11: Empfaenger (von dnhost je Sitzung gestartet) und Versand
mailsrv: sinix/mailsrv.c
	$(CC) $(CFLAGS) sinix/mailsrv.c -o mailsrv

nmlprobe: sinix/nmlprobe.c sinix/dnclient.c sinix/compat.c
	$(CC) $(CFLAGS) sinix/nmlprobe.c sinix/dnclient.c sinix/compat.c -o nmlprobe -lsocket -lnsl

dnmop: sinix/dnmop.c sinix/dnclient.c sinix/compat.c sinix/mopdev.h sinix/mopimg.c
	$(CC) $(CFLAGS) sinix/dnmop.c sinix/mopimg.c sinix/dnclient.c sinix/compat.c -o dnmop -lsocket -lnsl

dnmail: sinix/dnmail.c sinix/dnclient.c sinix/compat.c
	$(CC) $(CFLAGS) sinix/dnmail.c sinix/dnclient.c sinix/compat.c -o dnmail -lsocket -lnsl

# Zweite MAC auf einer Karte? (Entwicklungswerkzeug, nicht installiert)
srcprobe: sinix/srcprobe.c
	$(CC) $(CFLAGS) sinix/srcprobe.c -o srcprobe

# Test von falsrv ohne Netz und ohne root (nicht installiert):
#   ./faltest ./falsrv <eigener-user>
faltest: sinix/faltest.c dap/dap.c sinix/compat.c falsrv
	$(CC) $(CFLAGS) sinix/faltest.c dap/dap.c sinix/compat.c -o faltest

dnlogin: sinix/dnlogin.c sinix/dnclient.c cterm/cterm.c sinix/compat.c
	$(CC) $(CFLAGS) sinix/dnlogin.c sinix/dnclient.c cterm/cterm.c \
	    sinix/compat.c -o dnlogin -lsocket -lnsl

# DAP/FAL-Werkzeuge: ein Programm, Verhalten nach Aufrufname (Links)
dnfal: sinix/dnfal.c sinix/dnclient.c dap/dap.c sinix/compat.c
	$(CC) $(CFLAGS) sinix/dnfal.c sinix/dnclient.c dap/dap.c \
	    sinix/compat.c -o dnfal -lsocket -lnsl
	for n in dndir dntype dncopy dndel dnren; do rm -f $$n; ln -s dnfal $$n; done

dnnodes: sinix/dnnodes.c sinix/dnclient.c nml/nml.c sinix/compat.c
	$(CC) $(CFLAGS) sinix/dnnodes.c sinix/dnclient.c nml/nml.c \
	    sinix/compat.c -o dnnodes -lsocket -lnsl

latcli: lat/lat.c sinix/latcli.c sinix/latcache.c sinix/compat.c
	$(CC) $(CFLAGS) -Ilat -Isinix lat/lat.c sinix/latcli.c sinix/latcache.c sinix/compat.c -o latcli

latgwd: lat/lat.c sinix/latgwd.c sinix/compat.c
	$(CC) $(CFLAGS) -Ilat lat/lat.c sinix/latgwd.c sinix/compat.c -o latgwd -lsocket -lnsl

latcached: lat/lat.c sinix/latcached.c sinix/latcache.c sinix/compat.c
	$(CC) $(CFLAGS) -Ilat -Isinix lat/lat.c sinix/latcached.c sinix/latcache.c sinix/compat.c -o latcached

latcview: sinix/latcview.c sinix/latcache.c
	$(CC) $(CFLAGS) -Isinix sinix/latcview.c sinix/latcache.c -o latcview -lcurses

dlpiprobe: sinix/dlpiprobe.c
	$(CC) $(CFLAGS) sinix/dlpiprobe.c -o dlpiprobe

mcprobe: sinix/mcprobe.c
	$(CC) $(CFLAGS) sinix/mcprobe.c -o mcprobe

# SVR4-Paket DECnetLAT (relocatable, BASEDIR=/opt -> /opt/decnet-lat).
# Laeuft als normaler User; installieren dann als root - Pfad ABSOLUT
# angeben, sonst haelt SVR4 ihn fuer einen Geraete-Alias:
#   pkgadd -d <Pfad>/pkg/i386/decnetlat-$(VERSION)-i386.pkg
# Auf MIPS (Reliant UNIX):  make CC=gcc package
# VERSION muss zu pkg/build/pkginfo passen. Schema M.xx.yy: xx = neue Teil-
# funktion (yy dann 00), yy = Fehlerkorrektur.
PKG     = DECnetLAT
VERSION = 2.10.04
SPOOL   = /tmp/pkgspool
LICSPOOL = /tmp/pkgspool-lic

# Das fertige Paket (ohne Lizenzschluessel) landet in pkg/<PLAT>/ und wird
# mit ins Repo eingecheckt; dort liegt immer nur die aktuelle Version.
# ARCH = Architektur im Paket (pkgadd prueft sie), PLAT = Verzeichnis und
# Dateiname. Leer = automatisch aus uname -s: SINIX-N/-P/-Y -> R3000/mips,
# SINIX-L/-M/-Z -> i386/i386 (pkg/build/platform.sh).
PLAT    =
ARCH    =
SETPLAT = a=`sh pkg/build/platform.sh arch $(ARCH)` && p=`sh pkg/build/platform.sh plat $(PLAT)`

package: all
	$(SETPLAT) && rm -rf $(SPOOL)/$(PKG) pkg/$$p/decnetlat-*-$$p.pkg
	[ -d $(SPOOL) ] || mkdir -p $(SPOOL)
	$(SETPLAT) && { [ -d pkg/$$p ] || mkdir -p pkg/$$p; } && \
	    pkgmk -o -a $$a -r `pwd` -d $(SPOOL) -f pkg/build/prototype && \
	    pkgtrans -s $(SPOOL) `pwd`/pkg/$$p/decnetlat-$(VERSION)-$$p.pkg $(PKG)

# Lizenz-Experiment: ein Datastream mit DECnetREG (Registrierung) und einer
# DECnetLAT-Variante, die nur mit gueltiger Registrierung installiert.
# Gleiche Binaries wie "package"; die Scripts bekommen pkg/build/dnlkey.sh (und
# DECnetLAT das Gate pkg/build/gate.sh) vorangestellt, erzeugt nach */gen/.
# Die prototype der Variante entsteht aus pkg/build/prototype (eine Dateiliste).
package-lic: all
	rm -rf pkg/build/gen pkg/build-reg/gen $(LICSPOOL)/DECnetLAT $(LICSPOOL)/DECnetREG decnetlat-lic-$(VERSION)-*.pkg
	mkdir pkg/build/gen pkg/build-reg/gen
	sed 's/^NAME=.*/&, licence key experiment/' pkg/build/pkginfo > pkg/build/gen/pkginfo.lic
	( echo '#!/bin/sh'; cat pkg/build/dnlkey.sh; sed 's/@VERSION@/$(VERSION)/' pkg/build/gate.sh; sed '1d' pkg/build/request ) > pkg/build/gen/request.lic
	sed -e 's|^i pkginfo$$|i pkginfo=pkginfo.lic|' \
	    -e 's|^i copyright=\.\./\.\./LICENSE$$|i copyright=../../../LICENSE|' \
	    -e 's|^i request$$|i request=request.lic|' \
	    -e 's|^i postinstall$$|i postinstall=../postinstall|' \
	    -e 's|^i preremove$$|i preremove=../preremove|' pkg/build/prototype > pkg/build/gen/prototype.lic
	echo 'i depend=../depend' >> pkg/build/gen/prototype.lic
	( echo '#!/bin/sh'; cat pkg/build/dnlkey.sh; sed '1d' pkg/build-reg/request ) > pkg/build-reg/gen/request
	( echo '#!/bin/sh'; cat pkg/build/dnlkey.sh; sed '1d' pkg/build-reg/postinstall ) > pkg/build-reg/gen/postinstall
	( echo '#!/bin/sh'; cat pkg/build/dnlkey.sh; sed '1d' pkg/build-reg/dnlkey ) > pkg/build-reg/gen/dnlkey
	[ -d $(LICSPOOL) ] || mkdir -p $(LICSPOOL)
	$(SETPLAT) && \
	    pkgmk -o -a $$a -r `pwd` -d $(LICSPOOL) -f pkg/build-reg/prototype && \
	    pkgmk -o -a $$a -r `pwd` -d $(LICSPOOL) -f pkg/build/gen/prototype.lic && \
	    pkgtrans -s $(LICSPOOL) `pwd`/decnetlat-lic-$(VERSION)-$$p.pkg DECnetREG DECnetLAT

clean:
	rm -f dnhost falsrv faltest nmlprobe srcprobe mailsrv dnmail dnmop dnlogin dnfal dnnodes dndir dntype dncopy dndel dnren latcli latgwd latcached latcview dlpiprobe mcprobe *.o *.pkg
	rm -rf pkg/build/gen pkg/build-reg/gen
