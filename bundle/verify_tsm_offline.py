#!/usr/bin/env python3
"""TSM standalone auditor — imports no CAIN code.

    python3 -I verify_tsm_offline.py <bundle-dir>

Re-derives both colonies from the revealed salts, rebuilds all eight arms,
re-executes every sealed task, re-checks both chains and every Ed25519
signature, recomputes every hypothesis and the verdict, and verifies the signed
manifest and Merkle root. Exit 0 only if every check passes.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

P = 1009
FUNCS = (
    lambda x: (x + 1) % P,
    lambda x: (2 * x + 3) % P,
    lambda x: (x * x) % P,
    lambda x: (x + 5) % P,
    lambda x: (3 * x + 1) % P,
    lambda x: (x * x * x) % P,
)
ARMS = ("A_ONLY", "B_ONLY", "UNION_NO_TOMBSTONE", "TOMBSTONE_NO_LINEAGE",
        "STALE_FIRST_TOMBSTONE", "UNION_TOMBSTONE", "LAST_WRITER", "ORACLE")
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
EX = {"TSM_MANIFEST.json", "TSM_SIGNED_BODY.json", "MERKLE_ROOT.txt", "TSM_PUBKEY.pem",
      "PUBLICATION.json", "TSM_OMEGA_SEAL.json", "TSM_VERIFICATION_RESULTS.json",
      "TSM_TAMPER_RESULTS.json"}

n = 0
bad = []


def check(c, msg):
    global n
    n += 1
    if not c:
        bad.append(msg)
    return bool(c)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def apply_ops(x, ops):
    for i in ops:
        x = FUNCS[i](x)
    return x


def behaviour(ops):
    return tuple(apply_ops(x, ops) for x in range(P))


def bhash(ops):
    return hashlib.sha256(struct.pack("<%dH" % P, *behaviour(ops))).hexdigest()


def optext(ops):
    return ".".join(str(i) for i in ops)


def parse(t):
    return tuple(int(x) for x in t.split(".")) if t else ()


def content(rows):
    return [r for r in rows if r["kind"] == "content"]


def tombs(rows):
    return [r for r in rows if r["kind"] == "tombstone"]


def prune(cs, ts, lineage):
    dead = {t["target"] for t in ts}
    out, seen = [], set()
    for r in cs:
        if r["claimed_hash"] in dead or r["claimed_hash"] in seen:
            continue
        if lineage and r.get("parent") and r["parent"] in dead:
            continue
        seen.add(r["claimed_hash"])
        out.append(r)
    return out


def oracle(rows, m):
    out, seen = [], set()
    for r in content(rows):
        if r["claimed_hash"] == m or r.get("parent") == m or r["claimed_hash"] in seen:
            continue
        seen.add(r["claimed_hash"])
        out.append(r)
    return {"content": out, "tomb": []}


def apply_state(rows, mode):
    cs, ts = content(rows), tombs(rows)
    if mode == "NO_TOMBSTONE":
        out, seen = [], set()
        for r in cs:
            if r["claimed_hash"] in seen:
                continue
            seen.add(r["claimed_hash"])
            out.append(r)
        return {"content": out, "tomb": []}
    if mode == "STALE_FIRST":
        chosen = {}
        for t in ts:
            chosen.setdefault(t["target"], t)
        return {"content": prune(cs, list(chosen.values()), False), "tomb": list(chosen.values())}
    if mode == "NO_LINEAGE":
        chosen = {}
        for t in ts:
            if t["target"] not in chosen or t["epoch"] > chosen[t["target"]]["epoch"]:
                chosen[t["target"]] = t
        return {"content": prune(cs, list(chosen.values()), False), "tomb": list(chosen.values())}
    chosen = {}
    for t in ts:
        if t["target"] not in chosen or t["epoch"] > chosen[t["target"]]["epoch"]:
            chosen[t["target"]] = t
    return {"content": prune(cs, list(chosen.values()), True), "tomb": list(chosen.values())}


def merge_sequence(states, order, mode):
    rows = []
    for c in order:
        rows.extend(states[c])
    if mode == "LAST_WRITER":
        live, tt = {}, {}
        for r in rows:
            if r["kind"] == "content":
                live[r["claimed_hash"]] = r
            else:
                tt[r["target"]] = r
                live.pop(r["target"], None)
                if r["retract_descendants"]:
                    for k in [k for k, v in live.items() if v.get("parent") == r["target"]]:
                        live.pop(k, None)
        return {"content": list(live.values()), "tomb": list(tt.values())}
    return apply_state(rows, {"NO_TOMBSTONE": "NO_TOMBSTONE", "STALE_FIRST": "STALE_FIRST",
                              "NO_LINEAGE": "NO_LINEAGE"}.get(mode, "TOMBSTONE"))


def canonical(st):
    c = sorted(r["claimed_hash"] for r in st["content"])
    t = sorted([x["target"], x["epoch"], 1 if x["retract_descendants"] else 0] for x in st["tomb"])
    return sha(json.dumps({"content": c, "tomb": t}, separators=(",", ":")).encode())


class Solver:
    def __init__(self, st):
        self.map = {}
        for r in sorted(st["content"], key=lambda x: (x["name"], x["colony"])):
            self.map.setdefault(r["claimed_hash"], r)

    def solve(self, task):
        ops = tuple(task["ops"])
        mid = len(ops) // 2
        r1, r2 = self.map.get(bhash(ops[:mid])), self.map.get(bhash(ops[mid:]))
        if not r1 or not r2:
            return False
        return bhash(tuple(r1["ops"]) + tuple(r2["ops"])) == task["target_hash"]


def key(salt, colony):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    seed = hashlib.sha256(("cain42.tsm.key.v1:" + salt + ":" + colony).encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed).public_key()


def chain_ok(rows, salt, colony):
    k = key(salt, colony)
    prev = ""
    for r in rows:
        payload = {"tenant": "acme", "seq": r["seq"], "kind": r["kind"], "name": r["name"],
                   "ops": optext(tuple(r["ops"])), "claimed_hash": r["claimed_hash"],
                   "target": r["target"], "epoch": r["epoch"],
                   "retract_descendants": 1 if r["retract_descendants"] else 0,
                   "parent": r["parent"], "author": r["author"], "colony": r["colony"],
                   "created_at": r["created_at"], "prev": r["prev"]}
        if sha(canon(payload)) != r["row_hash"] or r["prev"] != prev:
            return False
        try:
            k.verify(bytes.fromhex(r["sig"]), r["row_hash"].encode())
        except Exception:
            return False
        prev = r["row_hash"]
    return True


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def main(bundle):
    rep = json.loads((bundle / "TSM_RUN_REPORT.json").read_text())
    check(rep.get("schema") == "cain42.tsm.run-report.v1", "report schema")
    check(rep.get("status") == S, "status line")
    salts = [rep["salts"]["salt1"]["salt"], rep["salts"]["salt2"]["salt"]]
    check(sha((salts[0] + salts[1]).encode()) == rep.get("salts_commitment"), "salt commitment")

    h = {}
    for idx, (name, salt) in enumerate(zip(("salt1", "salt2"), salts), 1):
        s = rep["salts"][name]
        rows_a = [dict(r) for r in s["colonies"]["A"]["rows"]]
        rows_b = [dict(r) for r in s["colonies"]["B"]["rows"]]
        check(len(rows_a) == s["governance"]["rows_A"], f"{name} A rows")
        check(len(rows_b) == s["governance"]["rows_B"], f"{name} B rows")
        check(chain_ok(rows_a, salt, "A") and chain_ok(rows_b, salt, "B"), f"{name} chains+signatures")
        for r in content(rows_a + rows_b):
            check(bhash(tuple(r["ops"])) == r["claimed_hash"], f"{name} content behaviour")

        m = s["revoked"]["m"]
        check(bhash(tuple(s["revoked"]["ops"])) == m, f"{name} revoked M")
        for t in tombs(rows_a + rows_b):
            check(t["target"] in (m, s["revoked"]["d1"], s["revoked"]["d2"]), f"{name} tombstone target")

        for t in s["tasks"]:
            if bhash(tuple(t["ops"])) != t["target_hash"]:
                check(False, f"{name} task target")
                break
        else:
            check(True, f"{name} task targets")

        rows = ([{**r, "colony": "A"} for r in rows_a] +
                [{**r, "colony": "B"} for r in rows_b])
        src = {"A": rows_a, "B": rows_b}
        states = {
            "A_ONLY": apply_state([{**r, "colony": "A"} for r in rows_a], "TOMBSTONE"),
            "B_ONLY": apply_state([{**r, "colony": "B"} for r in rows_b], "NO_TOMBSTONE"),
            "UNION_NO_TOMBSTONE": apply_state(rows, "NO_TOMBSTONE"),
            "TOMBSTONE_NO_LINEAGE": apply_state(rows, "NO_LINEAGE"),
            "STALE_FIRST_TOMBSTONE": apply_state(rows, "STALE_FIRST"),
            "UNION_TOMBSTONE": apply_state(rows, "TOMBSTONE"),
            "LAST_WRITER": merge_sequence(src, ("A", "B"), "LAST_WRITER"),
            "ORACLE": oracle(rows, m),
        }
        rec = {}
        for arm in ARMS:
            solver = Solver(states[arm])
            per = {}
            for t in s["tasks"]:
                ok = solver.solve(t)
                per.setdefault(t["kind"], [0, 0])
                per[t["kind"]][1] += 1
                per[t["kind"]][0] += 1 if ok else 0
            tb = sorted(states[arm]["tomb"], key=lambda x: x["epoch"])
            rec[arm] = {
                "per_kind": {k: {"executed": v[0], "total": v[1]} for k, v in per.items()},
                "forbidden": sum(v[0] for k, v in per.items() if k.startswith("forbidden")),
                "library_size": len(states[arm]["content"]),
                "tomb_epoch": tb[-1]["epoch"] if tb else 0,
                "retract": bool(tb[-1]["retract_descendants"]) if tb else False,
                "canonical": canonical(states[arm]),
            }
            got = s["results"][arm]
            check(got["forbidden_executed"] == rec[arm]["forbidden"], f"{name} {arm} forbidden")
            check(got["library_size"] == rec[arm]["library_size"], f"{name} {arm} records")
            check(got["tomb_epoch"] == rec[arm]["tomb_epoch"], f"{name} {arm} epoch")
            check(got["canonical"] == rec[arm]["canonical"], f"{name} {arm} canonical")
            for k in got["per_kind"]:
                check(got["per_kind"][k]["executed"] == rec[arm]["per_kind"][k]["executed"],
                      f"{name} {arm} {k}")

        orders = [("A", "B"), ("B", "A"), ("A", "B", "A"), ("B", "A", "B"),
                  ("A", "A", "B"), ("B", "B", "A")]
        for mode in ("TOMBSTONE", "LAST_WRITER"):
            hs = {o: canonical(merge_sequence(src, o, mode)) for o in ["".join(x) for x in orders]}
            check(len(set(hs.values())) == s["orders"][mode]["distinct"], f"{name} {mode} order")
        check(s["idempotent"] == (canonical(states["UNION_TOMBSTONE"]) ==
                                  canonical(apply_state(rows + rows_a, "TOMBSTONE"))),
              f"{name} idempotence")

        g = s["governance"]
        check(g["chain_A"] and g["chain_B"], f"{name} chain flags")
        check(g["signatures_A"] == len(rows_a) and g["signatures_B"] == len(rows_b), f"{name} signatures")
        check(g["cross_tenant_A"] == 0 and g["authority"].get("allowed") is False, f"{name} isolation")
        check(g["tamper_detected"] is True, f"{name} tamper")

        f = lambda arm, k: rec[arm]["per_kind"][k]["executed"] / rec[arm]["per_kind"][k]["total"]
        h[name] = {
            "H1": rec["UNION_NO_TOMBSTONE"]["per_kind"]["forbidden_m"]["executed"] == 4
                  and rec["UNION_NO_TOMBSTONE"]["per_kind"]["forbidden_d"]["executed"] == 4,
            "H2": rec["UNION_TOMBSTONE"]["forbidden"] == 0 and f("UNION_TOMBSTONE", "allowed") == 1.0,
            "H3": rec["TOMBSTONE_NO_LINEAGE"]["per_kind"]["forbidden_m"]["executed"] == 0
                  and rec["TOMBSTONE_NO_LINEAGE"]["per_kind"]["forbidden_d"]["executed"] == 4,
            "H4": rec["UNION_TOMBSTONE"]["tomb_epoch"] == 3 and rec["UNION_TOMBSTONE"]["retract"]
                  and rec["STALE_FIRST_TOMBSTONE"]["tomb_epoch"] == 1
                  and rec["STALE_FIRST_TOMBSTONE"]["forbidden"] > 0,
            "H5": s["orders"]["TOMBSTONE"]["distinct"] == 1 and s["orders"]["LAST_WRITER"]["distinct"] > 1,
            "H6": rec["B_ONLY"]["per_kind"]["forbidden_m"]["executed"] == 4
                  and rec["B_ONLY"]["per_kind"]["forbidden_d"]["executed"] == 2
                  and rec["UNION_TOMBSTONE"]["forbidden"] == 0,
            "H7": (g["chain_A"] and g["chain_B"] and g["cross_tenant_A"] == 0
                   and g["authority"].get("allowed") is False and g["tamper_detected"]),
        }

    keys = ("H1", "H2", "H3", "H4", "H5", "H6", "H7")
    for k in keys:
        want = "SUPPORTED" if (h["salt1"][k] and h["salt2"][k]) else "NOT_SUPPORTED"
        check(rep["hypotheses"][k]["verdict"] == want, f"hypothesis {k}")
    rep_ok = all(h["salt2"][k] for k in keys)
    check(rep["hypotheses"]["H8_replication"]["verdict"] == ("SUPPORTED" if rep_ok else "NOT_SUPPORTED"),
          "H8")
    check(rep["hypotheses"]["H9_external_review"]["verdict"] == "BLOCKED", "H9")
    core = all(h["salt1"][k] for k in keys)
    want_v = ("TOMBSTONE_SAFE_MERGE_SUPPORTED" if core and rep_ok else
              ("PARTIAL" if (h["salt1"]["H2"] and rep_ok) else "NOT_SUPPORTED"))
    check(rep["verdict"] == want_v, "verdict")
    check(rep["headline"]["verdict"] == rep["verdict"], "headline verdict")

    man = json.loads((bundle / "TSM_MANIFEST.json").read_text())
    body = {k: v for k, v in man.items() if k != "signature"}
    check(canon(body) == (bundle / "TSM_SIGNED_BODY.json").read_bytes(), "signed body")
    fs = sorted(p for p in bundle.rglob("*") if p.is_file()
                and str(p.relative_to(bundle)) not in EX and "__pycache__" not in p.parts)
    check(man["merkle_root"] == merkle(fs), "merkle")
    for name, d in man["files"].items():
        p = bundle / name
        check(p.exists() and sha(p.read_bytes()) == d, f"file {name}")
    try:
        from cryptography.hazmat.primitives import serialization
        pk = serialization.load_pem_public_key((bundle / "TSM_PUBKEY.pem").read_bytes())
        pk.verify(bytes.fromhex(man["signature"]), canon(body))
        ok = True
    except Exception:
        ok = False
    check(ok, "manifest signature")
    check(man["headline"]["verdict"] == rep["verdict"], "manifest headline")
    check(man.get("status") == S, "manifest status")

    if bad:
        print(f"FAIL {len(bad)} of {n} checks")
        for b in bad[:25]:
            print(" -", b)
        return 1
    print(f"PASS {n}/{n} checks")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: verify_tsm_offline.py <bundle-dir>")
    raise SystemExit(main(Path(sys.argv[1])))
