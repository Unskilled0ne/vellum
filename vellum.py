#!/usr/bin/env python3
"""vellum - a tamper-evident, hash-chained append-only audit log.

Each record is linked to the one before it with a keyed hash (HMAC-SHA256):

    mac[i] = HMAC(key, mac[i-1] || seq[i] || ts[i] || payload[i])

The chain starts from a fixed genesis MAC. Because every link covers the
previous link, changing, inserting, deleting or reordering any record breaks
the chain from that point on. The verifier recomputes the chain with the key
and reports the first record whose stored MAC does not match -- so tampering is
not merely detected, it is *located*.

Threat model: an adversary may read and modify the log file at rest but does not
possess the HMAC key (held by the writer/verifier, e.g. a monitored log shipper
or an append-only sink). Without the key they cannot forge a valid MAC, so any
edit is evident. See README for what this does and does not cover.
"""
from __future__ import annotations

import hmac
import json
import sys
from hashlib import sha256

GENESIS = b"vellum-genesis-v1"


def _mac(key: bytes, prev: bytes, seq: int, ts: str, payload: str) -> str:
    msg = prev + str(seq).encode() + b"|" + ts.encode() + b"|" + payload.encode()
    return hmac.new(key, msg, sha256).hexdigest()


def append(path: str, key: bytes, payload: str, ts: str) -> None:
    """Append one record, chaining it to the current tail."""
    records = _load(path)
    prev = bytes.fromhex(records[-1]["mac"]) if records else GENESIS
    seq = (records[-1]["seq"] + 1) if records else 0
    rec = {"seq": seq, "ts": ts, "payload": payload,
           "mac": _mac(key, prev, seq, ts, payload)}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def _load(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
    except FileNotFoundError:
        return []


def verify(path: str, key: bytes) -> tuple[bool, str]:
    """Recompute the chain. Return (ok, message); message locates any break."""
    records = _load(path)
    prev = GENESIS
    for i, rec in enumerate(records):
        for field in ("seq", "ts", "payload", "mac"):
            if field not in rec:
                return False, f"record {i} is missing field {field!r}"
        if rec["seq"] != i:
            return False, (f"record at position {i} has seq {rec['seq']} "
                           f"(expected {i}) -- insertion, deletion or reorder")
        expect = _mac(key, prev, rec["seq"], rec["ts"], rec["payload"])
        if not hmac.compare_digest(expect, rec["mac"]):
            return False, f"record {i} (seq {rec['seq']}) fails its MAC -- content was altered"
        prev = bytes.fromhex(rec["mac"])
    return True, f"chain intact: {len(records)} record(s) verified"


def _main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: vellum.py <verify|append> <path> [payload] (key from VELLUM_KEY)",
              file=sys.stderr)
        return 2
    import os
    key = os.environ.get("VELLUM_KEY", "").encode()
    if not key:
        print("VELLUM_KEY is not set", file=sys.stderr)
        return 2
    cmd, path = argv[1], argv[2]
    if cmd == "append":
        append(path, key, argv[3], argv[4] if len(argv) > 4 else "1970-01-01T00:00:00Z")
        return 0
    if cmd == "verify":
        ok, msg = verify(path, key)
        print(("OK: " if ok else "TAMPERED: ") + msg)
        return 0 if ok else 1
    print(f"unknown command {cmd!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
