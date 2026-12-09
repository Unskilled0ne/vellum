> **Moved.** This guard is now `vellum` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# vellum

**A tamper-evident audit log that proves — in CI — it catches every edit, deletion, reorder and splice, and locates it.**

`vellum` is an append-only log where each record is chained to the one before
it with a keyed hash (HMAC-SHA256):

```
mac[i] = HMAC(key, mac[i-1] || seq[i] || ts[i] || payload[i])
```

Because every link covers the previous link, altering any record breaks the
chain from that point forward. The verifier recomputes the chain with the key
and reports the **first** record that fails — so tampering is not just detected,
it is located.

```
pristine log         ─► verify ─► chain intact                      → PASS
one payload edited    ─► verify ─► "record 3 fails its MAC"          → TAMPERED
a record deleted      ─► verify ─► seq gap at position 2            → TAMPERED
two records reordered ─► verify ─► seq mismatch                     → TAMPERED
a forged record spliced in ─► verify ─► MAC mismatch               → TAMPERED
verified with the wrong key ─► verify ─► fails at record 0         → TAMPERED
```

CI runs all of these on every push. A log integrity scheme that cannot be shown
to reject a tampered log is just a hope; `vellum` demonstrates both directions.

## Threat model

An adversary may read and modify the log file at rest — edit a line, drop one,
reorder them, paste in a forged entry — but does **not** hold the HMAC key. The
key lives with the writer and the verifier (for example a monitored log shipper,
or an append-only sink that signs as it ingests). Without the key an attacker
cannot recompute a valid MAC, so any change to the stored log is evident on the
next verification.

## Use it

```bash
export VELLUM_KEY='a-secret-only-the-writer-holds'

python3 vellum.py append audit.jsonl "user=alice action=login"  2026-12-04T09:00:00Z
python3 vellum.py append audit.jsonl "user=alice action=export" 2026-12-04T09:01:00Z

python3 vellum.py verify audit.jsonl        # -> OK: chain intact: 2 record(s) verified
```

Run the full two-way proof (requires Docker):

```bash
bash tests/run_integrity.sh
```

Expected tail:

```
 vellum integrity: 8 passed, 0 failed
```

## Layout

```
vellum.py                 the chained log: append() and verify()
tests/test_integrity.py   the two-way proof (pristine verifies; every tamper is caught + located)
tests/run_integrity.sh    runs the proof in a pinned Python image
.github/workflows/        CI: the integrity proof + shellcheck
```

## Limits (what this does and does not prove)

- **Tail truncation is not detectable from the log alone.** Dropping the *last*
  records leaves a shorter but internally valid chain — this is an inherent
  property of a hash chain, and the test marks it as an expected PASS. The
  standard remedy is an **external anchor**: periodically publish the latest MAC
  (the chain head) somewhere append-only/witnessed, so a verifier can confirm
  the log still extends the anchored head. vellum deliberately keeps the core
  small and documents the anchor rather than pretending the chain alone covers
  it.
- **It is tamper-*evident*, not tamper-*proof*.** It does not stop an attacker
  with write access from modifying the file; it guarantees the change is caught
  at verification. Pair it with append-only storage/WORM for prevention.
- **Security rests on the key.** An adversary who obtains the HMAC key can
  rewrite history undetectably. Protect the key (HSM/KMS, or a separate signing
  service) and verify off the logging host.
- **It chains records, not wall-clock truth.** Timestamps are data inside the
  record; vellum proves the sequence was not altered, not that a given time is
  accurate.

## License

MIT — see [LICENSE](LICENSE).
