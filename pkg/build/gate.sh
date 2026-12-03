# --- Lizenz-Gate (nur in der Lizenz-Variante von DECnetLAT) ---
# Steht im request-Script zwischen pkg/build/dnlkey.sh und der normalen Abfrage.
# Ohne gueltige Registrierung (DECnetREG) oder wenn der Schluessel erst fuer
# eine neuere Version gilt, bricht die Installation hier ab (Exit 3).
# @VERSION@ ersetzt der Build durch die Paketversion.
# DN_REGFILE (nur zum Testen) ersetzt den Pfad der Registrierungsdatei.

REGFILE=${DN_REGFILE:-/etc/default/decnetreg}
PKGVER=@VERSION@

if [ ! -r $REGFILE ]; then
	echo "" >&2
	echo "DECnetLAT (Lizenz-Experiment): nicht registriert - $REGFILE fehlt." >&2
	echo "Zuerst DECnetREG installieren, oder das freie DECnetLAT-Paket nehmen." >&2
	exit 3
fi
. $REGFILE
if dnl_check "$LICENSEE" "$KEY"; then :; else
	echo "" >&2
	echo "DECnetLAT (Lizenz-Experiment): Registrierung ungueltig -" >&2
	echo "der Schluessel passt nicht zu '$LICENSEE'." >&2
	exit 3
fi
if dnl_ver_ok $DNL_KVER $PKGVER; then :; else
	echo "" >&2
	echo "DECnetLAT (Lizenz-Experiment): der Schluessel gilt erst ab Version" >&2
	echo "$DNL_KVER, dieses Paket ist $PKGVER. Neueres Paket oder aelteren Schluessel." >&2
	exit 3
fi
echo "" >&2
echo "Registriert fuer $LICENSEE - Schluessel ab $DNL_KVER, Paket $PKGVER: ok." >&2
