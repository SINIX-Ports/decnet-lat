#!/bin/sh
# platform.sh arch|plat [wert] - Architektur fuers Paket bzw. Verzeichnis/
# Dateiname unter pkg/. Mit [wert] (make ARCH=... PLAT=...) gilt dieser.
#   SINIX-N, -P, -Y (auch ReliantUNIX-N, -P, -Y)   MIPS    R3000  mips
#   SINIX-L, -M, -Z                                Intel   i386   i386
# Bis 5.42 meldet sich MIPS als SINIX-N/-P/-Y, der Name Reliant UNIX kam mit
# der 64-Bit-Variante 5.43. Die Endung ist dieselbe, nur sie zaehlt hier.
# DN_UNAME (nur zum Testen) ersetzt die Ausgabe von uname -s.
#
# SPDX-License-Identifier: GPL-2.0-or-later

if [ -n "$2" ]; then
	echo $2
	exit 0
fi
sys=${DN_UNAME:-`uname -s`}
case "$sys" in
*-[NPY])	arch=R3000 plat=mips ;;
*-[LMZ])	arch=i386 plat=i386 ;;
*)	echo "platform.sh: unbekanntes System '$sys' - make ARCH=... PLAT=... angeben" >&2
	exit 1 ;;
esac
case "$1" in
arch)	echo $arch ;;
plat)	echo $plat ;;
*)	echo "usage: $0 arch|plat [wert]" >&2; exit 2 ;;
esac
