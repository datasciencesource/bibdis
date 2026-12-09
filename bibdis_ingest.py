#!/usr/bin/env python3
"""BIBDIS v2 - Session ING: ingest the three source tables ONCE (phases 1-3).
Remote MySQL --Sqoop--> HDFS /bibdis/<table>/raw --get--> /dataset/bibdis/<dataset>/raw
Then cut the 100k and 1M subsets from stock4M. Logs: /bibdis_logs/ING/

usage: python3 bibdis_ingest.py                 # all tables
       python3 bibdis_ingest.py table_stock100  # one table
The MySQL password is typed once (hidden) and passed to Sqoop through a temporary
file in /dev/shm (permission 600) that is deleted when the script ends."""
import getpass, json, os, re, shutil, subprocess, sys, time
from datetime import datetime
import bibdis_config as CFG
import bibdis_common as B

SESSION = "ING"

def run(cmd, logf):
    t0 = time.perf_counter()
    with open(logf, "a") as lf:
        lf.write("\n$ %s\n" % cmd)
        r = subprocess.run(cmd, shell=True, stdout=lf, stderr=subprocess.STDOUT)
    return r.returncode, time.perf_counter() - t0

def main():
    tables = sys.argv[1:] or list(CFG.TABLES)
    out = os.path.join(CFG.LOG_DIR, SESSION); os.makedirs(out, exist_ok=True)
    sys.stdout = B.Tee(os.path.join(out, "console.log"))
    start = datetime.now()
    print("=" * 78); print(" BIBDIS  Session ING - Ingestion (Remote MySQL -> Sqoop -> HDFS)"); print("=" * 78)
    pw = getpass.getpass("MySQL password for %s@%s: " % (CFG.DB_USER, CFG.DB_HOST))
    pwf = "/dev/shm/bibdis_pw_%d" % os.getpid()
    fd = os.open(pwf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, pw.encode()); os.close(fd); del pw
    conn = "--connect jdbc:mysql://%s/%s --username %s --password-file file://%s" % (CFG.DB_HOST, CFG.DB_NAME, CFG.DB_USER, pwf)
    print("[INFO] Recording environment (ping 20x, speedtest) ...")
    env = B.environment(net=True)
    env.update({"session": SESSION, "date": start.date().isoformat(), "start": start.strftime("%H:%M:%S")})
    rows = []
    try:
        for tbl in tables:
            ds = CFG.TABLES[tbl]; slog = os.path.join(out, "sqoop_%s.log" % tbl)
            # source count via sqoop eval (Connector/J)
            r = subprocess.run("sqoop eval %s --query \"SELECT COUNT(*) FROM %s\"" % (conn, tbl), shell=True,
                               capture_output=True, text=True)
            m = re.findall(r"\|\s*(\d+)\s*\|", r.stdout)
            src = int(m[-1]) if m else -1
            mappers = CFG.SPLIT_TABLES.get(tbl, 1)
            split = "-m %d --split-by id" % mappers if mappers > 1 else "-m 1"
            hdfs_raw = "%s/%s/raw" % (CFG.HDFS_BASE, tbl)
            print("\n[S1] Sqoop import %s (source %s records, %d mapper%s) ..." % (tbl, f"{src:,}", mappers, "s" if mappers > 1 else ""))
            t_start = datetime.now()
            rc, secs = run("sqoop import -Dmapreduce.map.speculative=false %s --table %s --target-dir %s "
                           "--delete-target-dir %s" % (conn, tbl, hdfs_raw, split), slog)
            if rc != 0:
                print("[FAIL] Sqoop import failed - see %s" % slog); rows.append([tbl, ds, src, "", "", "", "FAIL", slog]); continue
            d = B.raw_dir(ds); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
            rc2, secs2 = run("hdfs dfs -get %s/part-m-* %s/" % (hdfs_raw, d), slog)
            n = B.count_rows(ds); size = sum(os.path.getsize(f) for f in B.part_files(ds))
            ok = "OK" if n == src else "MISMATCH"
            print("[OK]  %s: %s records in HDFS, %s bytes, import %.1f s, copy %.1f s, count %s"
                  % (tbl, f"{n:,}", f"{size:,}", secs, secs2, ok))
            rows.append([tbl, ds, src, n, ok, size, "%.1f" % secs, "%.1f" % secs2, t_start.strftime("%H:%M:%S"),
                         datetime.now().strftime("%H:%M:%S"), os.path.basename(slog)])
    finally:
        os.remove(pwf)
    # subsets cut from stock4M in stored (id) order
    for sub, (src_ds, n_sub) in CFG.SUBSETS.items():
        if not B.part_files(src_ds):
            continue
        d = B.raw_dir(sub); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        with open(os.path.join(d, "part-m-00000"), "w", encoding="utf-8") as outf:
            for i, f in enumerate(B.stream_rows(src_ds)):
                if i >= n_sub:
                    break
                outf.write(",".join(f) + "\n")
        print("[OK]  subset %s: first %s records of %s" % (sub, f"{n_sub:,}", src_ds))
    env["end"] = datetime.now().strftime("%H:%M:%S")
    B.write_csv(os.path.join(out, "part0.csv"), [[k, v] for k, v in env.items()], ["field", "value"])
    B.write_csv(os.path.join(out, "part1.csv"), rows,
                ["table", "dataset", "source_count", "hdfs_count", "count_match", "bytes", "import_s", "copy_s",
                 "start", "end", "log"])
    print("\n" + "=" * 78)
    print(" %-16s %12s %12s %8s %10s" % ("Table", "Source", "In HDFS", "Match", "Import (s)"))
    for r in rows:
        if len(r) > 6:
            print(" %-16s %12s %12s %8s %10s" % (r[0], f"{r[2]:,}", f"{r[3]:,}", r[4], r[6]))
    print("=" * 78); print(" Logs: %s" % out)

if __name__ == "__main__":
    main()
