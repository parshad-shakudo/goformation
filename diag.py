#!/usr/bin/env python3
# Diagnose shard login: which (server_name, db) combination makes the shard evaluate
# credentials (18456) vs complain 40613.
import json, time, socket
import sqlbrute as S

def probe(tag, host, port, user, pw, db, sname):
    r = S.tds_login(host, port, user, pw, db, timeout=15, server_name=sname)
    print(tag, json.dumps({k: r.get(k) for k in ("ack", "db", "sname", "errs", "exc", "rawlen")},
                          ensure_ascii=False)[:330], flush=True)
    return r

g = S.get_routing("Remitee")
print("[gw-routing]", json.dumps({k: g.get(k) for k in ("host", "port", "errs", "exc")}, ensure_ascii=False)[:300], flush=True)
if not g.get("host"):
    print("===END===", flush=True); raise SystemExit
h, p = g["host"], g["port"]

for db in ("Remitee", "master"):
    for sname in ("remiteesql.database.windows.net", h, ""):
        probe("[%s|%s|%s]" % (db, sname[:22] or "EMPTY", "bad"), h, p, "zz9q_nosuch", "zz9qWrong9!", db, sname)
        time.sleep(0.6)
probe("[good|shard-name|Remitee]", h, p, "sqladmin", "S@ns0n", "Remitee", h)
probe("[good|gw-name|Remitee]", h, p, "sqladmin", "S@ns0n", "Remitee", S.SQLHOST)
time.sleep(0.5)
# gateway direct, follow routing on a fresh socket with the good password
probe("[good|gateway]", S.SQLHOST, S.SQLPORT, "sqladmin", "S@ns0n", "Remitee", S.SQLHOST)
print("===END===", flush=True)
