#!/usr/bin/env python3
"""BIBDIS v2 - Verification and analytics authorization (Algorithm 2). Revised from bebdis_analysis.py.
Verifies /dataset/bibdis/<dataset>/protected/part-h-* against the key and the LATEST anchor.
The analysis runs only if the dataset is verified (AUTHORIZED); otherwise it is BLOCKED.

usage: python3 bibdis_verify.py stock100"""
import hmac, os, sys, time
from decimal import Decimal
import bibdis_config as CFG
import bibdis_common as B

def protected_rows(ds):
    for f in B.part_files(ds, "h"):
        with open(f, encoding="utf-8", errors="replace") as inf:
            for local, line in enumerate(inf, 1):
                line = line.rstrip("\r\n")
                if line:
                    parts = line.split(",")
                    yield f, local, parts[:-1], parts[-1]

def analysis(ds):
    n = 0; qty = Decimal(0); value = Decimal(0)
    for _, _, f, _ in protected_rows(ds):
        n += 1; q = Decimal(f[3]); qty += q; value += q * Decimal(f[2])
    print("\n[OK] Analysis executed")
    print("[RESULT] Records          : %s" % f"{n:,}")
    print("[RESULT] Total quantity   : %s" % f"{qty:,.1f}")
    print("[RESULT] Stock value      : %s" % f"{value:,.2f}")

def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 bibdis_verify.py <dataset>")
    ds = sys.argv[1]; key = B.load_key(create=False); a = B.read_anchor(ds)
    if a is None:
        sys.exit("[FAIL] No anchor for %s - run bibdis_protect.py first" % ds)
    t = B.tag(ds, a["epoch"]); prev = None; L = None; where = None; i = 0; t0 = time.perf_counter()
    for f, local, fields, stored in protected_rows(ds):
        i += 1; c = B.canon(fields)
        prev = hmac.digest(key, t + c, "sha256") if prev is None else hmac.digest(key, c + prev, "sha256")
        if L is None and not hmac.compare_digest(prev.hex(), stored.strip().lower()):
            L, where = i, (os.path.basename(f), local)
    ms = (time.perf_counter() - t0) * 1000
    head = prev.hex() if prev else ""
    reason = ""
    if L is None and i != a["n"]:
        L = min(i, a["n"]) + 1; reason = "record count %d differs from anchored count %d" % (i, a["n"])
    elif L is None and head != a["head"]:
        reason = "chain head differs from anchor (replayed or regenerated chain)"
    print("[INFO] Dataset %s | anchor epoch %d | anchored records %s | verification %.1f ms"
          % (ds, a["epoch"], f"{a['n']:,}", ms))
    if L is None and not reason:
        print("[OK] Integrity VERIFIED -> dataset TRUSTED -> analytics AUTHORIZED")
        analysis(ds); return
    print("\n[FAIL] Integrity validation FAILED -> dataset COMPROMISED")
    if where:
        print("[TAMPERED] First mismatch at record %d (%s, row %d)" % (L, where[0], where[1]))
    elif L:
        print("[TAMPERED] First mismatch at record %d: %s" % (L, reason))
    else:
        print("[TAMPERED] " + reason)
    print("[STOP] Analytics BLOCKED. Analysis not executed.")
    sys.exit(1)

if __name__ == "__main__":
    main()
