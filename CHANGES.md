# DECnetLAT - Aenderungen

Neueste Version zuerst. Versionen ab 2.03.00: M.xx.yy - xx = neue Teilfunktion,
yy = Fehlerkorrektur. Davor einstellig (1.0 bis 2.2). Alles vor 2.10.01 entstand
in einem frueheren Repository; diese Liste ist daraus zusammengefasst.

## 2.10.06 (04.12.2026)

**Korrigiert / geaendert**

- Das Paket zeigt die GPL bei der Installation auch auf Intel an (SINIX-Z gibt
  die Lizenzdatei des Pakets nicht von selbst aus).
- `dndir`, `dntype`, `dncopy`, `dndel` und `dnren` sind Hardlinks auf `dnfal`
  statt symbolischer Links.

## 2.10.05 (04.12.2026)

**Korrigiert / geaendert**

- LAT unter Last: beide Seiten beantworteten doppelte Pakete immer wieder mit
  Wiederholungen; die Quittung in einem doppelten Paket wurde nicht
  ausgewertet. Auf beiden Seiten einer Verbindung aktualisieren.
- `latgwd` nimmt bis zu 16 statt 4 LAT-Verbindungen gleichzeitig an (jeder
  `latcli` ist eine eigene). Weitere wurden mit `no session` abgewiesen.
- `latcli` beendet die Verbindung sauber, wenn sein Terminal verschwindet
  (SIGHUP); vorher blieb sie beim Partner noch minutenlang belegt.
- Uebersetzt auch als 64-Bit-Programm (Reliant UNIX, CDS++ mit `-Klp64`); neu:
  `sinix/dlprim.h`. Die Pakete bleiben 32 Bit.

## 2.10.04 (04.12.2026)

**Korrigiert / geaendert**

- `dnhost` stuerzte unter SINIX-Z ab, wenn ein lokales Programm (`dncopy`,
  `dnlogin` ...) genau endete, waehrend `dnhost` ihm noch schrieb (SIGPIPE).
  DECnet war dann bis zum Reboot weg. Betraf alle Versionen ab 2.1 auf Intel;
  Reliant UNIX war nicht betroffen. **Update empfohlen**.

## 2.10.03 (04.12.2026)

**Korrigiert / geaendert**

- `dncopy` holt Binaerdateien mit genauer Laenge (vorher auf ein Vielfaches
  von 512 Byte aufgefuellt).

## 2.10.02 (04.12.2026)

**Korrigiert / geaendert**

- Mail zwischen zwei SINIX-Rechnern: kam verstuemmelt an oder blieb haengen.
  Die Korrektur muss auf dem Empfaenger installiert sein.
- `dndir`, `dntype`, `dncopy`, `dndel`, `dnren`: die Links zeigten unter
  SINIX-Z ins Leere; `postinstall` legt sie jetzt an.

## 2.10.01 (04.12.2026)

**Neu**

- Reliant UNIX-N (MIPS): eigenes Paket, `ARCH=R3000`, mit gcc 3.0.2 gebaut.
  Architektur beim Paketbau automatisch aus `uname -s`.
- `pkgadd` fragt die Netzwerk-Schnittstelle ab (Vorschlag: Karte ohne IP).

**Korrigiert / geaendert**

- `latcli` nimmt `iface=` aus `/etc/default/decnet` statt fest `wd0`.
- MOP-Geraetecode nach Treiber; NML-Kennung passt unter Reliant UNIX.
- `dlpiprobe`: Adresse waehlbar, prueft das Zuruecksetzen der MAC.

## 2.10.00 (01.12.2026)

**Neu**

- MOP Downline Load: Bootserver fuer DECserver, VAXstation, NetBSD/VAX ...
  (VMS/MOP-Images, a.out, ELF32), Teilfunktionen einzeln schaltbar.
- `dnmop image`, `dnmop loadtest`.

## 2.09.01 (01.12.2026)

**Korrigiert / geaendert**

- NML-Zaehler des Executors zaehlen ab dem Start von `dnhost`.

## 2.09.00 (01.12.2026)

**Neu**

- NML-Zaehler: `NCP SHOW EXECUTOR / NODE / CIRCUITS / LINES COUNTERS`.

## 2.08.01 (01.12.2026)

**Neu**

- `dnren` (Umbenennen auf anderen Knoten).

**Korrigiert / geaendert**

- FAL-Server: RENAME und DELETE mit `;*` von VMS ohne Fehlermeldung.

## 2.08.00 (01.12.2026)

**Neu**

- MOP: Stationskennung, Zaehler, Loopback; Werkzeug `dnmop`.

## 2.07.00 (01.12.2026)

**Neu**

- NML-Server (nur lesend): `NCP TELL <knoten> SHOW ...` von VMS aus.

## 2.06.00 (01.12.2026)

**Neu**

- VMS-Mail (MAIL-11) senden und empfangen: `dnmail`, `mail KNOTEN::BENUTZER`.

## 2.05.01 (01.12.2026)

**Korrigiert / geaendert**

- FAL-Server an das Verhalten von echtem VMS angepasst.

## 2.05.00 (01.12.2026)

**Neu**

- FAL-Server: Dateizugriff von VMS auf den SINIX-Rechner.

## 2.04.00 (01.12.2026)

**Neu**

- `dnnodes`: Knotendatenbank anderer Knoten lesen (NML).

## 2.03.00 (01.12.2026)

**Korrigiert / geaendert**

- Neues Versionsschema M.xx.yy, sonst wie 2.2.

## 2.2 (01.12.2026)

**Neu**

- `dndir`, `dntype`, `dncopy`, `dndel`: Dateien auf anderen DECnet-Knoten.
- PATH-Eintrag in `/etc/profile`.

## 2.1 (01.12.2026)

**Neu**

- `dnlogin` (SET HOST von SINIX aus); lokale DECnet-API in `dnhost`.

## 2.0 (01.12.2026)

**Korrigiert / geaendert**

- SET HOST: Vollbildprogramme ohne verrutschte Zeichen.

## 1.7-1.9 (01.12.2026)

**Korrigiert / geaendert**

- SET HOST-Gateway: Log, Abbaugrund, Nachrichtengroesse, Byte-Zaehler.

## 1.6 (01.12.2026)

**Neu**

- SET HOST-Gateway (CTERM): von VMS zum SINIX-Login.

## 1.5 (01.12.2026)

**Neu**

- Lizenzschluessel-Experiment als zweite Verpackung (`make package-lic`).

## 1.4 (01.12.2026)

**Korrigiert / geaendert**

- `latgwd` protokolliert das Sitzungsende; Dienste stoppen sanft.

## 1.3 (01.12.2026)

**Neu**

- `mcprobe` (Empfangsdiagnose).

**Korrigiert / geaendert**

- Node-Cache und Logs unabhaengig von der `umask` lesbar.

## 1.2 (01.12.2026)

**Neu**

- `pkgadd` fragt den LAT-Service-Namen ab.

## 1.1 (01.12.2026)

**Neu**

- `pkgadd` fragt DECnet-Adresse und Knotennamen ab.

## 1.0 (01.12.2026)

**Neu**

- Erste Fassung: DECnet-Phase-IV-Endnode, LAT-Client, LAT-Gateway und
  Node-Cache fuer SINIX-Z 5.42, als SVR4-Paket.
