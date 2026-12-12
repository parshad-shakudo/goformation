#!/usr/bin/env python3
# Dump the TDS login response in detail: every token incl all ENVCHANGE types,
# then (if a routing token is present) connect to the shard and re-login there.
import json, time, struct, socket
import sqlbrute as S


def all_tokens(raw):
    i = 0; res = []
    while i < len(raw):
        tok = raw[i]
        if tok in (0xAA, 0xAB):
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            seg = raw[i+3:i+1+ln]
            num = struct.unpack("<I", seg[0:4])[0]
            cch = struct.unpack("<H", seg[6:8])[0]
            res.append(("ERROR" if tok == 0xAA else "INFO", num,
                        seg[8:8+cch*2].decode("utf-16-le", "replace")[:200]))
            i += 1 + ln
        elif tok == 0xAD:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            res.append(("LOGINACK", 0, raw[i+3:i+1+ln].hex()[:90]))
            i += 1 + ln
        elif tok == 0xE3:
            ln = struct.unpack("<H", raw[i+1:i+3])[0]
            seg = raw[i+3:i+1+ln]
            etype = seg[0] if seg else -1
            info = "type=%d len=%d hex=%s" % (etype, len(seg), seg[:48].hex())
            if etype == 17:
                try:
                    nlen = struct.unpack("<H", seg[1:3])[0]
                    host = seg[3:3+nlen].decode("utf-16-le")
                    port = struct.unpack("<H", seg[3+nlen:5+nlen])[0]
                    info += " ROUTING=%s:%d" % (host, port)
                    res.append(("ROUTING", 0, "%s:%d" % (host, port)))
                except Exception as e:
                    info += " route-parse-exc"
            if etype in (1, 2):
                try:
                    info += " val=" + seg[1:].decode("utf-16-le", "replace")[:60]
                except Exception:
                    pass
            res.append(("ENVCHANGE", etype, info))
            i += 1 + ln
        elif tok in (0xFD, 0xFE, 0xE5, 0xEE, 0x79):
            ln = struct.unpack("<H", raw[i+1:i+3])[0] if i + 3 <= len(raw) else 0
            i += 1 + ln if ln else 1
        else:
            i += 1
    return res


def session(user, pw, db):
    """Open gateway conn, login, dump all tokens; follow routing on same socket if needed."""
    s = None
    try:
        s = socket.create_connection((S.SQLHOST, S.SQLPORT), timeout=15); s.settimeout(15)
        s.sendall(S.tds_prelogin_pkt(0x01))
        while True:
            h = b""
            while len(h) < 8: h += s.recv(8 - len(h))
            ln = struct.unpack(">H", h[2:4])[0]
            l = b""
            while len(l) < ln - 8: l += s.recv(ln - 8 - len(l))
            if h[1] & 1: break
        t = S.TdsTls(s); t.hs()
        t.send_app(S.login7(user, pw, db))
        raw = t.read_app()
        print("[rawlen]", len(raw), "hex[:120]", raw[:120].hex(), flush=True)
        toks = all_tokens(raw)
        print("[tokens]", json.dumps(toks, ensure_ascii=False)[:1500], flush=True)
        route = [x[2] for x in toks if x[0] == "ROUTING"]
        ack = any(x[0] == "LOGINACK" for x in toks)
        err = [x for x in toks if x[0] == "ERROR"]
        print("[judge]", json.dumps({"ack": ack, "err": err, "route": route}, ensure_ascii=False)[:400], flush=True)
        if route and ack:
            host, port = route[0].rsplit(":", 1)
            print("[redirect]", host, port, flush=True)
            s2 = socket.create_connection((host, int(port)), timeout=15); s2.settimeout(15)
            s2.sendall(S.tds_prelogin_pkt(0x01))
            while True:
                h = b""
                while len(h) < 8: h += s2.recv(8 - len(h))
                ln = struct.unpack(">H", h[2:4])[0]
                l = b""
                while len(l) < ln - 8: l += s2.recv(ln - 8 - len(l))
                if h[1] & 1: break
            t2 = S.TdsTls(s2); t2.hs()
            t2.send_app(S.login7(user, pw, db))
            raw2 = t2.read_app()
            print("[shard rawlen]", len(raw2), "hex[:120]", raw2[:120].hex(), flush=True)
            toks2 = all_tokens(raw2)
            print("[shard tokens]", json.dumps(toks2, ensure_ascii=False)[:1500], flush=True)
            if any(x[0] == "LOGINACK" for x in toks2):
                t2.send_app(S.sql_batch_pkt("SELECT 1 AS ok"))
                r3 = t2.read_app()
                print("[shard batch]", json.dumps(all_tokens(r3), ensure_ascii=False)[:600], flush=True)
            s2.close()
    except Exception as e:
        print("[exc]", type(e).__name__, str(e)[:150], flush=True)
    finally:
        try: s.close()
        except Exception: pass


for u, p in (("zz9q_nosuch", "zz9qWrong9!"), ("sqladmin", "S@ns0n"), ("sqladmin", "TotallyWrong1!")):
    print("=== case", u, p, flush=True)
    session(u, p, "master")
    time.sleep(0.5)
print("===END===", flush=True)
