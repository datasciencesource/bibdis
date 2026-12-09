#!/usr/bin/env python3
"""BIBDIS v2 - experiment runner. All results go to CSV logs in /bibdis_logs/<session>/.

usage:
  python3 bibdis_experiment.py detection [dataset ...]   # E1-E3 (default: stock100 stock20K stock4M_100k)
  python3 bibdis_experiment.py perf [dataset ...]        # E4    (default: stock20K stock4M_100k stock4M_1M stock4M)
  python3 bibdis_experiment.py parallel                  # E5    (stock4M_1M)
  python3 bibdis_experiment.py all
Requires bibdis_ingest.py to have been run (data in /dataset/bibdis/<dataset>/raw)."""
import json, os, random, subprocess, sys, time
from datetime import datetime
from multiprocessing import get_context
import hmac
import bibdis_config as CFG
import bibdis_common as B

# ------------------------------------------------------------------ helpers --
def open_session(name, title):
    out = os.path.join(CFG.LOG_DIR, name); os.makedirs(out, exist_ok=True)
    for f in ("runs.csv", "summary.csv", "perf.csv", "parallel.csv", "dynamic.csv", "part0.csv", "part1.csv"):
        p = os.path.join(out, f)
        if os.path.exists(p):
            os.remove(p)
    sys.stdout = B.Tee(os.path.join(out, "console.log"))
    start = datetime.now()
    print("=" * 86); print(" BIBDIS  %s   Session %s" % (title, name)); print("=" * 86)
    env = B.environment(net=False)
    env.update({"session": name, "date": start.date().isoformat(), "start": start.strftime("%H:%M:%S")})
    return out, env, start

def close_session(out, env, extra=None):
    env["end"] = datetime.now().strftime("%H:%M:%S")
    if extra:
        env.update(extra)
    B.write_csv(os.path.join(out, "part0.csv"), [[k, v] for k, v in env.items()], ["field", "value"])

def pct(a, b):
    return "-" if b == 0 else "%.0f%%" % (100.0 * a / b)

# ================================================================ E1-E3 ======
RUN_HDR = ["session", "experiment", "dataset", "n", "scenario", "threat_model", "run", "run_seed", "method",
           "tamper_positions", "n_positions", "expected_L", "status", "detected_L", "chunk_rows",
           "dataset_status", "decision", "correct_detection", "correct_localization", "correct_decision",
           "false_positive", "verify_ms", "stored_head16", "observed_digest16", "timestamp"]

def detection(ds, idx):
    session = "E1-E3_S%02d_%s" % (idx, ds)
    out, env, start = open_session(session, "E1-E3 Detection, Adversarial and Baselines")
    rows = B.load_rows(ds); n = len(rows)
    if n == 0:
        sys.exit("[FAIL] No data for %s" % ds)
    key = B.load_key()
    print(" Dataset: %s   Records: %s   Seed: %d   Runs/scenario: %d   Logs: %s"
          % (ds, f"{n:,}", CFG.MASTER_SEED, CFG.RUNS, out))
    print("-" * 86)
    # protect once at the current epoch (2). For replay (T11), every run creates its own older
    # legitimate version (epoch 1) that differs from the current data at a random row.
    ctx = {"key": key, "ds": ds, "epoch": 2}
    octx = dict(ctx, epoch=1)
    ref, stage = {}, []
    for m in B.METHODS:
        t0 = time.perf_counter(); ref[m.key] = m.build(rows, ctx); tb = time.perf_counter() - t0
        stage.append([m.key, m.name, n, "%.4f" % tb, m.ref_bytes(*ref[m.key])])
    B.write_csv(os.path.join(out, "part1.csv"), stage, ["method_key", "method", "n", "protection_s", "reference_bytes"])
    bib_head = ref["bibdis"][1]["head"].hex()
    print(" Protection: %s records, BIBDIS chain head %s..." % (f"{n:,}", bib_head[:16]))
    print("-" * 86)
    agg = {}
    t_all = time.perf_counter()
    for scen in B.ORDER:
        tm = B.SCEN[scen][1]
        for run in range(1, CFG.RUNS + 1):
            rs = B.run_seed(ds, scen, run); rng = random.Random(rs)
            if scen == "T11":
                q = rng.randint(1, n); trows = list(rows); trows[q - 1] = B._new_qty(trows[q - 1], rng)
                ps, expL = [q], None
                old = {m.key: m.build(trows, octx)[0] for m in B.METHODS}
            else:
                trows, ps, expL = B.tamper(rows, scen, rng)
            batch = []
            for m in B.METHODS:
                r_ref, anchor = ref[m.key]
                if scen == "T11":
                    r_ref = old[m.key]
                elif scen == "T12":
                    r_ref = m.attacker_rebuild(trows, ctx, r_ref, expL)
                t0 = time.perf_counter(); det, L, chunk, dig = m.verify(trows, r_ref, anchor, ctx); ms = (time.perf_counter() - t0) * 1000
                benign = scen in B.BENIGN
                cd = int(det != benign)
                if benign or scen == "T11":
                    cl = ""
                elif chunk:
                    cl = int(det and chunk[0] <= expL <= chunk[1])
                else:
                    cl = int(det and L == expL)
                decision = "BLOCKED" if det else "AUTHORIZED"
                exp_code = "E3" if m.key != "bibdis" else ("E2" if tm == "adaptive" else "E1")
                stored = ref[m.key]
                sh16 = (stored[1]["head"].hex() if m.key == "bibdis" else
                        stored[1]["root"].hex() if m.key == "merkle" else
                        bytes(stored[0][-32:]).hex() if m.key == "v1chain" else "")[:16]
                batch.append([session, exp_code, ds, n, scen, tm, run, rs, m.key, " ".join(map(str, ps[:12])),
                              len(ps), expL if expL else "", "FAIL" if det else "PASS", L if L else "",
                              "%d-%d" % chunk if chunk else "", "COMPROMISED" if det else "TRUSTED", decision,
                              cd, cl, cd, int(benign and det) if benign else "", "%.3f" % ms, sh16, dig,
                              datetime.now().isoformat(timespec="seconds")])
                a = agg.setdefault((m.key, scen), {"runs": 0, "det": 0, "loc": 0, "locn": 0, "dec": 0, "fp": 0, "ms": 0.0})
                a["runs"] += 1; a["det"] += int(det); a["dec"] += cd; a["ms"] += ms
                if cl != "":
                    a["locn"] += 1; a["loc"] += cl
                if benign and det:
                    a["fp"] += 1
            B.write_csv(os.path.join(out, "runs.csv"), batch, RUN_HDR)
        a = agg[("bibdis", scen)]
        print(" %-4s %-38s runs %2d  detected %2d  localized %-5s decisions ok %2d  FP %d"
              % (scen, B.SCEN[scen][0][:38], a["runs"], a["det"], ("%d/%d" % (a["loc"], a["locn"])) if a["locn"] else "-",
                 a["dec"], a["fp"]), flush=True)
    # summary
    summ = []
    for m in B.METHODS:
        for scen in B.ORDER:
            a = agg[(m.key, scen)]
            summ.append([session, ds, n, m.key, scen, a["runs"], a["det"], a["loc"], a["locn"], a["dec"], a["fp"],
                         "%.3f" % (a["ms"] / a["runs"])])
    B.write_csv(os.path.join(out, "summary.csv"), summ,
                ["session", "dataset", "n", "method", "scenario", "runs", "detected", "localized", "loc_applicable",
                 "correct_decisions", "false_positives", "mean_verify_ms"])
    print("-" * 86)
    print(" %-30s %8s %8s %8s %8s %8s %8s" % ("Method", "DR T1-10", "DR T11", "DR T12", "LA", "FPR", "AA"))
    for m in B.METHODS:
        def s(keys, f):
            return sum(agg[(m.key, k)][f] for k in keys)
        tam = ["T%d" % i for i in range(1, 11)]
        allt = tam + ["T11", "T12"]
        dr = pct(s(tam, "det"), s(tam, "runs")); d11 = pct(s(["T11"], "det"), s(["T11"], "runs"))
        d12 = pct(s(["T12"], "det"), s(["T12"], "runs")); la = pct(s(allt, "loc"), s(allt, "locn"))
        fpr = pct(s(["T0", "N1"], "fp"), s(["T0", "N1"], "runs")); aa = pct(s(B.ORDER, "dec"), s(B.ORDER, "runs"))
        print(" %-30s %8s %8s %8s %8s %8s %8s" % (m.name[:30], dr, d11, d12, la, fpr, aa))
    total = sum(a["runs"] for a in agg.values())
    print("-" * 86)
    print(" Verifications logged: %s   Elapsed: %.1f min   Logs: %s" % (f"{total:,}", (time.perf_counter() - t_all) / 60, out))
    print("=" * 86)
    close_session(out, env, {"dataset": ds, "n": n, "runs_logged": total, "bibdis_head": bib_head})

# =================================================================== E4 ======
def perf_worker(ds, mkey):
    """Runs in a separate process: streams the dataset from disk; reports time, CPU, peak RSS."""
    import bibdis_common as Bw
    m = Bw.METHOD_BY_KEY[mkey]; ctx = {"key": Bw.load_key(), "ds": ds, "epoch": 1}
    def hwm():
        for ln in open("/proc/self/status"):
            if ln.startswith("VmHWM"):
                return int(ln.split()[1]) / 1024.0
        return 0.0
    def reset_hwm():
        try:
            open("/proc/self/clear_refs", "w").write("5"); return True
        except OSError:
            return False
    base = hwm(); reset_hwm()
    with Bw.CpuSampler() as cb:
        t0 = time.perf_counter(); r, a = m.build(Bw.stream_rows(ds), ctx); tb = time.perf_counter() - t0
    mb = hwm(); can_reset = reset_hwm()
    with Bw.CpuSampler() as cv:
        t0 = time.perf_counter(); det, L, _, _ = m.verify(Bw.stream_rows(ds), r, a, ctx); tv = time.perf_counter() - t0
    mv = hwm()
    print(json.dumps({"build_s": tb, "verify_s": tv, "build_cpu_mean": cb.mean, "build_cpu_peak": cb.peak,
                      "verify_cpu_mean": cv.mean, "verify_cpu_peak": cv.peak, "rss_base_mib": base,
                      "build_peak_mib": mb, "verify_peak_mib": mv, "hwm_reset": can_reset,
                      "ref_bytes": m.ref_bytes(r, a), "detected_on_clean_data": det}))

def perf(sets):
    session = "E4_S01"
    out, env, start = open_session(session, "E4 Performance and Scalability")
    sizes = {ds: B.count_rows(ds) for ds in sets}
    print(" Datasets: %s   Repetitions: %d   Methods: %d" % (", ".join("%s (%s)" % (d, f"{n:,}") for d, n in sizes.items()),
                                                          CFG.PERF_REPS, len(B.METHODS)))
    print("-" * 86)
    hdr = ["session", "dataset", "n", "method", "rep", "protection_s", "verification_s", "throughput_rps",
           "prot_cpu_mean_pct", "prot_cpu_peak_pct", "ver_cpu_mean_pct", "ver_cpu_peak_pct", "rss_base_mib",
           "prot_peak_mib", "ver_peak_mib", "reference_bytes", "timestamp"]
    res = {}
    for ds in sets:
        for rep in range(1, CFG.PERF_REPS + 1):
            for m in B.METHODS:
                r = subprocess.run([sys.executable, os.path.abspath(__file__), "_perf_worker", ds, m.key],
                                   capture_output=True, text=True)
                try:
                    j = json.loads(r.stdout.strip().splitlines()[-1])
                except Exception:
                    print("[FAIL] worker %s %s: %s" % (ds, m.key, r.stderr[-400:])); continue
                if j["detected_on_clean_data"]:
                    print("[WARN] %s flagged untampered %s" % (m.key, ds))
                B.write_csv(os.path.join(out, "perf.csv"), [[session, ds, sizes[ds], m.key, rep, "%.4f" % j["build_s"],
                            "%.4f" % j["verify_s"], "%.0f" % (sizes[ds] / j["verify_s"]), "%.1f" % j["build_cpu_mean"],
                            "%.1f" % j["build_cpu_peak"], "%.1f" % j["verify_cpu_mean"], "%.1f" % j["verify_cpu_peak"],
                            "%.1f" % j["rss_base_mib"], "%.1f" % j["build_peak_mib"], "%.1f" % j["verify_peak_mib"],
                            j["ref_bytes"], datetime.now().isoformat(timespec="seconds")]], hdr)
                res.setdefault((ds, m.key), []).append(j)
            print(" %-14s rep %d/%d done" % (ds, rep, CFG.PERF_REPS), flush=True)
    print("-" * 86)
    print(" %-14s %-8s %12s %12s %14s %9s %10s" % ("Dataset", "Method", "Protect (s)", "Verify (s)", "Records/s", "CPU pk %", "Mem (MiB)"))
    for ds in sets:
        for m in B.METHODS:
            js = res.get((ds, m.key), [])
            if not js:
                continue
            mean = lambda k: sum(j[k] for j in js) / len(js)
            print(" %-14s %-8s %12.3f %12.3f %14s %9.0f %10.1f" % (ds, m.key, mean("build_s"), mean("verify_s"),
                  f"{sizes[ds] / mean('verify_s'):,.0f}", max(j["verify_cpu_peak"] for j in js), mean("verify_peak_mib")))
    print("=" * 86); close_session(out, env, {"datasets": json.dumps(sizes)})

# =================================================================== E5 ======
_G = {}
def _seg_verify(args):
    s, lo, hi = args
    rows, key, ds, epoch, ref = _G["rows"], _G["key"], _G["ds"], _G["epoch"], _G["ref"]
    t = B.tag(ds + "#seg%d" % s, epoch); prev = None; L = None
    for i in range(lo, hi):
        c = B.canon(rows[i])
        prev = hmac.digest(key, t + c, "sha256") if prev is None else hmac.digest(key, c + prev, "sha256")
        if L is None and prev != ref[i * 32:i * 32 + 32]:
            L = i + 1
    return prev, L

def seg_build(rows, key, ds, epoch, seg):
    ref = bytearray(); heads = []
    for s, lo in enumerate(range(0, len(rows), seg)):
        t = B.tag(ds + "#seg%d" % s, epoch); prev = None
        for f in rows[lo:lo + seg]:
            c = B.canon(f)
            prev = hmac.digest(key, t + c, "sha256") if prev is None else hmac.digest(key, c + prev, "sha256")
            ref += prev
        heads.append(prev)
    top = hmac.digest(key, b"BIBDIS-v2-top|" + b"".join(heads), "sha256")
    return ref, top

def seg_verify(rows, key, ds, epoch, ref, top, seg, workers):
    _G.update(rows=rows, key=key, ds=ds, epoch=epoch, ref=ref)
    tasks = [(s, lo, min(lo + seg, len(rows))) for s, lo in enumerate(range(0, len(rows), seg))]
    if workers == 1:
        res = [_seg_verify(t) for t in tasks]
    else:
        with get_context("fork").Pool(workers) as p:
            res = p.map(_seg_verify, tasks, chunksize=1)
    heads = [h for h, _ in res]; Ls = [L for _, L in res if L]
    ok = hmac.compare_digest(hmac.digest(key, b"BIBDIS-v2-top|" + b"".join(heads), "sha256"), top) and not Ls
    return ok, (min(Ls) if Ls else None)

def parallel():
    ds = CFG.PARALLEL_SET; session = "E5_S01"
    out, env, start = open_session(session, "E5 Parallel Verification and Dynamic Updates")
    rows = B.load_rows(ds); n = len(rows); key = B.load_key(); seg = CFG.SEGMENT_ROWS
    print(" Dataset: %s (%s records)   Segment: %s rows   Workers: %s   Repetitions: %d"
          % (ds, f"{n:,}", f"{seg:,}", CFG.WORKERS, CFG.E5_REPS))
    print("-" * 86)
    ref, top = seg_build(rows, key, ds, 1, seg)
    hdr = ["session", "dataset", "n", "segment_rows", "workers", "rep", "verification_s", "valid", "sys_cpu_mean_pct",
           "sys_cpu_peak_pct", "timestamp"]
    times = {}
    for rep in range(1, CFG.E5_REPS + 1):
        for w in CFG.WORKERS:
            with B.CpuSampler("system") as cs:
                t0 = time.perf_counter(); ok, L = seg_verify(rows, key, ds, 1, ref, top, seg, w); dt = time.perf_counter() - t0
            times.setdefault(w, []).append(dt)
            B.write_csv(os.path.join(out, "parallel.csv"), [[session, ds, n, seg, w, rep, "%.4f" % dt, int(ok),
                        "%.1f" % cs.mean, "%.1f" % cs.peak, datetime.now().isoformat(timespec="seconds")]], hdr)
        print(" parallel rep %d/%d done" % (rep, CFG.E5_REPS), flush=True)
    # dynamic updates
    full = bytearray(); prev = None; t = B.tag(ds, 1)
    for f in rows:
        c = B.canon(f); prev = hmac.digest(key, t + c, "sha256") if prev is None else hmac.digest(key, c + prev, "sha256"); full += prev
    dh = ["session", "dataset", "n", "operation", "structure", "rep", "position", "seconds", "records_rehashed", "timestamp"]
    dyn = {}
    for rep in range(1, CFG.E5_REPS + 1):
        rng = random.Random(B.run_seed(ds, "DYN", rep)); p = rng.randint(1, n)
        new_rows = [B._new_row(rng, 90_000_000 + rep * 1000 + j) for j in range(1000)]
        t0 = time.perf_counter(); prv = bytes(full[-32:])
        for nr in new_rows:                       # 1,000 consecutive appends; mean per append
            prv = hmac.digest(key, B.canon(nr) + prv, "sha256")
        da = (time.perf_counter() - t0) / 1000
        edited = B._new_qty(rows[p - 1], rng)
        t0 = time.perf_counter(); prv = bytes(full[(p - 2) * 32:(p - 1) * 32]) if p > 1 else None
        for i in range(p - 1, n):
            c = B.canon(edited if i == p - 1 else rows[i])
            prv = hmac.digest(key, t + c, "sha256") if prv is None else hmac.digest(key, c + prv, "sha256")
        ds1 = time.perf_counter() - t0
        s = (p - 1) // seg; lo, hi = s * seg, min(s * seg + seg, n)
        t0 = time.perf_counter(); ts = B.tag(ds + "#seg%d" % s, 1); prv = None
        for i in range(lo, hi):
            c = B.canon(edited if i == p - 1 else rows[i])
            prv = hmac.digest(key, ts + c, "sha256") if prv is None else hmac.digest(key, c + prv, "sha256")
        hmac.digest(key, b"BIBDIS-v2-top|" + b"\x00" * 32 * ((n + seg - 1) // seg), "sha256")
        dsg = time.perf_counter() - t0
        now = datetime.now().isoformat(timespec="seconds")
        B.write_csv(os.path.join(out, "dynamic.csv"), [
            [session, ds, n, "append", "single chain", rep, n + 1, "%.9f" % da, 1, now],
            [session, ds, n, "in-place edit", "single chain", rep, p, "%.4f" % ds1, n - p + 1, now],
            [session, ds, n, "in-place edit", "segmented (s=%d)" % seg, rep, p, "%.4f" % dsg, hi - lo, now]], dh)
        dyn.setdefault("append", []).append((da, 1)); dyn.setdefault("single", []).append((ds1, n - p + 1))
        dyn.setdefault("segmented", []).append((dsg, hi - lo))
    print("-" * 86)
    base = sum(times[1]) / len(times[1])
    print(" %-10s %16s %10s" % ("Workers", "Verify (s)", "Speed-up"))
    for w in CFG.WORKERS:
        m = sum(times[w]) / len(times[w]); print(" %-10d %16.3f %10.2f" % (w, m, base / m))
    print("-" * 86)
    for k, lab in (("append", "Append 1 record"), ("single", "Edit, single chain"), ("segmented", "Edit, segmented chain")):
        v = dyn[k]; print(" %-24s %12.6f s   %12s records re-hashed (mean)" % (lab, sum(a for a, _ in v) / len(v), f"{sum(b for _, b in v) / len(v):,.0f}"))
    print("=" * 86); close_session(out, env, {"dataset": ds, "n": n})

# ================================================================== main =====
def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "_perf_worker":
        perf_worker(sys.argv[2], sys.argv[3]); return
    cmd = sys.argv[1] if len(sys.argv) > 1 else "all"
    args = sys.argv[2:]
    if cmd in ("detection", "all"):
        for i, ds in enumerate(args or CFG.DETECTION_SETS, 1):
            detection(ds, i)
    if cmd in ("perf", "all"):
        perf(args or CFG.PERF_SETS)
    if cmd in ("parallel", "all"):
        parallel()

if __name__ == "__main__":
    main()
