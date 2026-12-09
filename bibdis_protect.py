#!/usr/bin/env python3
"""BIBDIS v2 - Protection (Algorithm 1). Revised from bebdis_encryption.py.
Reads /dataset/bibdis/<dataset>/raw/part-m-*, builds the keyed HMAC-SHA256 chain, writes
/dataset/bibdis/<dataset>/protected/part-h-* (record + hash column), copies it to HDFS
/bibdis/<dataset>/protected, and appends a new anchor (new epoch) to /etc/bibdis/anchors.

usage: python3 bibdis_protect.py stock100 [--no-hdfs]"""
import hmac, os, shutil, subprocess, sys, time
import bibdis_config as CFG
import bibdis_common as B

def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 bibdis_protect.py <dataset> [--no-hdfs]")
    ds = sys.argv[1]
    if not B.part_files(ds):
        sys.exit("[FAIL] No raw files for %s - run bibdis_ingest.py first" % ds)
    key = B.load_key()
    old = B.read_anchor(ds); epoch = (old["epoch"] + 1) if old else 1
    t = B.tag(ds, epoch); out = os.path.join(CFG.DATA_DIR, ds, "protected")
    shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    t0 = time.perf_counter(); prev = None; n = 0
    for src in B.part_files(ds):
        dst = os.path.join(out, os.path.basename(src).replace("part-m-", "part-h-"))
        with open(src, encoding="utf-8", errors="replace") as inf, open(dst, "w", encoding="utf-8") as of:
            for line in inf:
                line = line.rstrip("\r\n")
                if not line:
                    continue
                c = B.canon(line.split(","))
                prev = hmac.digest(key, t + c, "sha256") if prev is None else hmac.digest(key, c + prev, "sha256")
                of.write(line + "," + prev.hex() + "\n"); n += 1
    secs = time.perf_counter() - t0
    a = B.append_anchor(ds, epoch, n, prev)
    print("[OK] Records protected : %s" % f"{n:,}")
    print("[OK] Protection time   : %.3f s" % secs)
    print("[OK] Anchor            : epoch %d -> %s" % (epoch, B.anchor_file(ds)))
    print("[OK] Chain head        : %s" % a["head"])
    print("[OK] Protected data    : %s/part-h-*" % out)
    if "--no-hdfs" not in sys.argv:
        hd = "%s/%s/protected" % (CFG.HDFS_BASE, ds)
        subprocess.run("hdfs dfs -mkdir -p %s && hdfs dfs -put -f %s/part-h-* %s/" % (hd, out, hd),
                       shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("[OK] Copied to HDFS    : %s" % hd)

if __name__ == "__main__":
    main()
