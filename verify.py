#!/usr/bin/env python3
# Focused verification: does sqladmin/S@ns0n actually authenticate, and can we read catalogs?
import json, time, socket
import sqlbrute as S

def show(tag, r):
    print(tag, json.dumps({k: r.get(k) for k in ("ack", "errs", "routing", "exc", "rawlen")},
                          ensure_ascii=False)[:420], flush=True)

def batch(tls, sql):
    tls.send_app(S.sql_batch_pkt(sql))
    raw = tls.read_app()
    out = []
    for tok, code, msg in S.parse_tokens(raw):
        if tok in ("ERROR", "INFO"):
            out.append("%s%d:%s" % (tok, code, msg[:200]))
    # row strings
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
        if x not in seen: seen.add(x); ded.append(x)
    return ded[:200]

cases = [("zz9q_nosuch", "zz9qWrong9!"), ("sqladmin", "S@ns0n"), ("sqladmin", "TotallyWrong1!")]
for u, p in cases:
    for db in ("master", "Remitee"):
        r = S.tds_login(S.SQLHOST, S.SQLPORT, u, p, db, timeout=12)
        show("[gw] %s/%s db=%s" % (u, p, db), r)
        if r.get("exc"): continue
        host, port = S.SQLHOST, S.SQLPORT
        if r.get("routing"):
            host, port = r["routing"][0].rsplit(":", 1); port = int(port)
            r2 = S.tds_login(host, port, u, p, db, timeout=12, keep=True)
            show("[shard] %s:%d %s db=%s" % (host, port, u, db), r2)
            if r2.get("ack") and r2.get("_tls"):
                try:
                    print("[q1]", json.dumps(batch(r2["_tls"], "SELECT name FROM sys.databases"), ensure_ascii=False)[:800], flush=True)
                except Exception as e:
                    print("[q1] EXC", repr(e)[:120], flush=True)
                S.close(r2)
        else:
            # no routing: try a batch on the gateway session itself
            r3 = S.tds_login(S.SQLHOST, S.SQLPORT, u, p, db, timeout=12, keep=True)
            if r3.get("ack") and r3.get("_tls"):
                try:
                    print("[gwq] %s/%s db=%s" % (u, db, json.dumps(batch(r3["_tls"], "SELECT 1 AS ok"), ensure_ascii=False)[:400]), flush=True)
                except Exception as e:
                    print("[gwq] EXC", repr(e)[:120], flush=True)
                S.close(r3)
        time.sleep(0.4)
print("===END===", flush=True)
