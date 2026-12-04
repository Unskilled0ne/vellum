#!/usr/bin/env python3
"""Two-way proof for vellum: a pristine chain must verify, and every tamper
must be detected *and located*. Stdlib only, so CI needs no network."""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("vellum", os.path.join(HERE, "..", "vellum.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

KEY = b"a-secret-only-the-writer-holds"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}")
        passed += 1
    else:
        print(f"  FAIL: {name} {detail}")
        failed += 1


def fresh(path, n=6):
    open(path, "w").close()
    for i in range(n):
        v.append(path, KEY, f"user=alice action=login n={i}", f"2026-12-04T00:00:0{i}Z")


def load(path):
    with open(path) as fh:
        return [json.loads(x) for x in fh if x.strip()]


def save(path, recs):
    with open(path, "w") as fh:
        for r in recs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def main():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "audit.jsonl")

    fresh(p)
    ok, msg = v.verify(p, KEY)
    check("pristine chain verifies", ok, msg)

    fresh(p); r = load(p); r[3]["payload"] = "user=alice action=delete_all"; save(p, r)
    ok, msg = v.verify(p, KEY)
    check("edited payload is detected", not ok)
    check("edit is located at the right record", "record 3" in msg, msg)

    fresh(p); r = load(p); del r[2]; save(p, r)
    ok, _ = v.verify(p, KEY)
    check("deleted record is detected", not ok)

    fresh(p); r = load(p); r[1], r[4] = r[4], r[1]; save(p, r)
    ok, _ = v.verify(p, KEY)
    check("reordered records are detected", not ok)

    fresh(p); r = load(p)
    r.insert(2, {"seq": 2, "ts": "2026-12-04T00:00:99Z", "payload": "forged", "mac": "00" * 32})
    for j, rec in enumerate(r):
        rec["seq"] = j
    save(p, r)
    ok, _ = v.verify(p, KEY)
    check("spliced-in forged record is detected", not ok)

    fresh(p); r = load(p); r = r[:-2]; save(p, r)
    ok, msg = v.verify(p, KEY)
    check("truncation still verifies a valid prefix (expected)", ok, msg)

    fresh(p)
    ok, _ = v.verify(p, b"wrong-key-the-attacker-guessed")
    check("the wrong key cannot verify a genuine log", not ok)

    print()
    print("=" * 46)
    print(f" vellum integrity: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
