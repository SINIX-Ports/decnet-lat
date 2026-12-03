#!/usr/bin/env python3
"""dnlkeygen - Schluessel fuer das DECnetLAT-Lizenz-Experiment erzeugen.

Toy-RSA: Signatur s = m^d mod n ueber m = H("DNL|<Version>|<LIZENZNEHMER>").
Das Paket (pkg/build/dnlkey.sh) enthaelt nur n und e und prueft s^e mod n == m;
erzeugen kann Schluessel nur, wer den privaten Exponenten d hat.

DEMONSTRATION, KEIN SCHUTZ: n hat 120 Bit und ist in Sekunden faktorisierbar,
es gibt kein Padding, H ist ein simpler Polynom-Hash. Gezeigt wird das Prinzip
(offener Pruefcode, geheimer Signierschluessel), nicht Sicherheit.

Schluesselformat:  DNL<M><mm>-XXXXXX-XXXXXX-XXXXXX-XXXXXX
  Version im Klartext (z.B. DNL203 = 2.03), dahinter s in Crockford-Base32.
  Ein Schluessel gilt AB seiner Version, verglichen als M*100+mm; die
  Patch-Stelle (2.03.yy) zaehlt nicht. Alte Schluessel DNL<M><m> (z.B.
  DNL11 = 1.1, signiert ueber "DNL|1.1|...") bleiben gueltig.

Aufrufe:
  dnlkeygen.py --init                   Schluesselpaar anlegen (~/.dnlkey)
  dnlkeygen.py --pub                    n und e fuer pkg/build/dnlkey.sh ausgeben
  dnlkeygen.py "Lizenznehmer" 2.03      Schluessel erzeugen (2.03.yy geht auch)
  dnlkeygen.py --check "Lizenznehmer" KEY
"""
import json, os, secrets, sys

ALPH = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"           # Crockford Base32
CHARS = " ,-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ|"  # Codes = Position+1
NBITS = 120
SIGDIGITS = 24                                       # 24*5 = 120 Bit
KEYFILE = os.path.expanduser("~/.dnlkey/private.json")


def norm(lic):
    s = " ".join(lic.upper().split())
    if not 1 <= len(s) <= 40 or any(c not in CHARS[:-1] for c in s):
        raise SystemExit("Lizenznehmer: 1-40 Zeichen aus A-Z 0-9 Leerzeichen , - .")
    return s


def parse_ver(v):
    try:
        parts = v.split(".")
        if len(parts) not in (2, 3):
            raise ValueError
        maj, mnr = int(parts[0]), int(parts[1])
    except ValueError:
        raise SystemExit("Version im Format M.mm oder M.mm.pp, z.B. 2.03")
    if not (0 <= maj <= 9 and 0 <= mnr <= 99):
        raise SystemExit("Version: Major 0-9, Minor 0-99")
    return maj, mnr


def h(msg, n):
    v = 0
    for c in msg:
        v = v * 257 + CHARS.index(c) + 1
    return v % n


def probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if probable_prime(c):
            return c


def init():
    if os.path.exists(KEYFILE):
        raise SystemExit(f"{KEYFILE} existiert schon - nicht ueberschrieben.")
    e = 65537
    while True:
        p, q = gen_prime(NBITS // 2), gen_prime(NBITS // 2)
        n, phi = p * q, (p - 1) * (q - 1)
        if p != q and n.bit_length() == NBITS and phi % e:
            break
    d = pow(e, -1, phi)
    os.makedirs(os.path.dirname(KEYFILE), mode=0o700, exist_ok=True)
    fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"n": n, "e": e, "d": d}, f)
    print(f"Schluesselpaar angelegt: {KEYFILE}")
    print_pub(n, e)


def load():
    try:
        with open(KEYFILE) as f:
            k = json.load(f)
    except FileNotFoundError:
        raise SystemExit(f"kein Schluesselpaar - erst: {sys.argv[0]} --init")
    return k["n"], k["e"], k["d"]


def print_pub(n, e):
    print(f"DNL_N={n}")
    print(f"DNL_E={e}")


def b32(s):
    out = ""
    for _ in range(SIGDIGITS):
        out = ALPH[s % 32] + out
        s //= 32
    return out


def unb32(t):
    t = t.replace("O", "0").replace("I", "1").replace("L", "1")
    v = 0
    for c in t:
        v = v * 32 + ALPH.index(c)
    return v


def make(lic, ver):
    n, e, d = load()
    lic = norm(lic)
    maj, mnr = parse_ver(ver)
    vs = f"{maj}.{mnr:02d}"
    m = h(f"DNL|{vs}|{lic}", n)
    s = b32(pow(m, d, n))
    key = f"DNL{maj}{mnr:02d}-" + "-".join(s[i:i + 6] for i in range(0, SIGDIGITS, 6))
    assert check(lic, key) == vs
    return lic, key


def check(lic, key):
    n, e, _ = load()
    lic = norm(lic)
    k = key.upper().replace("-", "").replace(" ", "")
    nv = len(k) - 3 - SIGDIGITS             # 2 = altes Format, 3 = neues
    if nv not in (2, 3) or not k.startswith("DNL") or not k[3:3 + nv].isdigit():
        return None
    vs = f"{k[3]}.{k[4:3 + nv]}"
    try:
        s = unb32(k[3 + nv:])
    except ValueError:
        return None
    if s >= n or pow(s, e, n) != h(f"DNL|{vs}|{lic}", n):
        return None
    return vs


def main(a):
    if a == ["--init"]:
        init()
    elif a == ["--pub"]:
        n, e, _ = load()
        print_pub(n, e)
    elif len(a) == 3 and a[0] == "--check":
        v = check(a[1], a[2])
        print(f"gueltig, gilt ab Version {v}" if v else "UNGUELTIG")
        sys.exit(0 if v else 1)
    elif len(a) == 2 and not a[0].startswith("-"):
        lic, key = make(a[0], a[1])
        print(f"Lizenznehmer: {lic}")
        print(f"Schluessel:   {key}")
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
