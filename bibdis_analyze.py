#!/usr/bin/env python3
"""BIBDIS v2 - analysis: reads all sessions in /bibdis_logs and writes the paper tables.
usage: python3 bibdis_analyze.py [log_dir] [out_dir]
Outputs (CSV + summary.json; figures at 300 dpi if matplotlib is installed)."""
import csv, glob, json, os, statistics as st, sys
from collections import defaultdict

LOG = sys.argv[1] if len(sys.argv) > 1 else "/bibdis_logs"
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(LOG, "analysis")
os.makedirs(OUT, exist_ok=True)
NAMES = {"crc32": "CRC32 (512-byte chunks)", "rowsha": "Per-row SHA-256", "merkle": "Merkle tree (SHA-256)",
         "v1chain": "Unkeyed chain (original BIBDIS)", "bibdis": "BIBDIS (keyed chain + anchor)"}
MORDER = ["crc32", "rowsha", "merkle", "v1chain", "bibdis"]
SORDER = ["T0", "N1"] + ["T%d" % i for i in range(1, 13)]
TAMPERED = ["T%d" % i for i in range(1, 13)]

def rd(path):
    return list(csv.DictReader(open(path, encoding="utf-8")))

def wr(name, header, rows):
    with open(os.path.join(OUT, name), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)

def pct(a, b):
    return round(100.0 * a / b, 2) if b else None

S = {"log_dir": LOG}
# ---------------------------------------------------------------- E1-E3 ----
runs = []
for p in sorted(glob.glob(os.path.join(LOG, "E1-E3_*", "runs.csv"))):
    runs += rd(p)
S["verifications_logged"] = len(runs)
agg = defaultdict(lambda: defaultdict(int))
for r in runs:
    for key in ((r["method"], r["scenario"], r["dataset"]), (r["method"], r["scenario"], "ALL")):
        a = agg[key]; a["runs"] += 1; a["det"] += int(r["status"] == "FAIL"); a["dec"] += int(r["correct_decision"])
        if r["correct_localization"] != "":
            a["locn"] += 1; a["loc"] += int(r["correct_localization"])
datasets = list(dict.fromkeys(r["dataset"] for r in runs))
sizes = {r["dataset"]: int(r["n"]) for r in runs}
S["detection_datasets"] = sizes
rows = []
for s in SORDER:
    a = agg[("bibdis", s, "ALL")]
    if not a["runs"]:
        continue
    benign = s in ("T0", "N1")
    rows.append([s, a["runs"], a["det"], pct(a["runs"] - a["det"], a["runs"]) if benign else pct(a["det"], a["runs"]),
                 pct(a["loc"], a["locn"]) if a["locn"] else "N/A", pct(a["dec"], a["runs"])])
wr("table_bibdis_scenarios.csv", ["scenario", "runs", "detected", "DR_or_pass_pct", "LA_pct", "AA_pct"], rows)

def overall(m, ds="ALL"):
    g = lambda sc, f: sum(agg[(m, s, ds)][f] for s in sc)
    data = ["T%d" % i for i in range(1, 11)]
    return {"DR_data_only": pct(g(data, "det"), g(data, "runs")), "DR_T11": pct(g(["T11"], "det"), g(["T11"], "runs")),
            "DR_T12": pct(g(["T12"], "det"), g(["T12"], "runs")),
            "LA_T12": pct(g(["T12"], "loc"), g(["T12"], "locn")), "LA_all": pct(g(TAMPERED, "loc"), g(TAMPERED, "locn")),
            "FPR_T0": pct(g(["T0"], "det"), g(["T0"], "runs")), "FPR_N1": pct(g(["N1"], "det"), g(["N1"], "runs")),
            "FPR_all": pct(g(["T0", "N1"], "det"), g(["T0", "N1"], "runs")), "AA": pct(g(SORDER, "dec"), g(SORDER, "runs")),
            "DR_all": pct(g(TAMPERED, "det"), g(TAMPERED, "runs")),
            "runs": g(SORDER, "runs"), "tampered_runs": g(TAMPERED, "runs"), "benign_runs": g(["T0", "N1"], "runs")}
S["overall"] = {m: overall(m) for m in MORDER if agg[(m, "T0", "ALL")]["runs"]}
S["overall_by_dataset"] = {ds: {m: overall(m, ds) for m in MORDER} for ds in datasets}
wr("table_baselines.csv", ["method", "DR_T1-T10", "DR_T11_replay", "DR_T12_regen", "LA_T12", "LA_all", "FPR_N1", "AA"],
   [[NAMES[m], o["DR_data_only"], o["DR_T11"], o["DR_T12"], o["LA_T12"], o["LA_all"], o["FPR_N1"], o["AA"]]
    for m, o in S["overall"].items()])
excerpt = []
for ds in datasets[:1]:
    for s in ["T0", "T1", "T2", "T4", "T6", "T10", "T11", "T12"]:
        x = [r for r in runs if r["method"] == "bibdis" and r["scenario"] == s and r["dataset"] == ds][:1]
        excerpt += [[r["scenario"], r["run"], r["run_seed"], r["tamper_positions"] or "-", r["expected_L"] or "-",
                     r["detected_L"] or "-", r["decision"], r["verify_ms"], r["observed_digest16"]] for r in x]
wr("table_raw_excerpt.csv", ["scenario", "run", "run_seed", "positions", "expected_L", "detected_L", "decision",
                             "verify_ms", "observed_digest16"], excerpt)
pos = defaultdict(set)
for r in runs:
    if r["method"] == "bibdis" and r["tamper_positions"]:
        pos[(r["dataset"], r["scenario"])].add(r["tamper_positions"])
S["distinct_position_sets"] = {"%s|%s" % k: len(v) for k, v in pos.items()}
# ------------------------------------------------------------------ E4 -----
perf = []
for p in glob.glob(os.path.join(LOG, "E4_*", "perf.csv")):
    perf += rd(p)
P = defaultdict(list)
for r in perf:
    P[(r["dataset"], r["method"])].append(r)
prow = []
for (ds, m), rs in sorted(P.items(), key=lambda x: (int(x[1][0]["n"]), MORDER.index(x[0][1]))):
    f = lambda k: [float(r[k]) for r in rs]
    sd = lambda v: st.stdev(v) if len(v) > 1 else 0.0
    n = int(rs[0]["n"])
    prow.append([ds, n, m, len(rs), st.mean(f("protection_s")), sd(f("protection_s")), st.mean(f("verification_s")),
                 sd(f("verification_s")), n / st.mean(f("verification_s")), 1e6 * st.mean(f("verification_s")) / n,
                 st.mean(f("ver_cpu_mean_pct")), max(f("ver_cpu_peak_pct")), st.mean(f("prot_peak_mib")),
                 st.mean(f("ver_peak_mib")), int(rs[0]["reference_bytes"])])
hdr = ["dataset", "n", "method", "reps", "prot_s_mean", "prot_s_sd", "ver_s_mean", "ver_s_sd", "throughput_rps",
       "us_per_record", "ver_cpu_mean_pct", "ver_cpu_peak_pct", "prot_peak_mib", "ver_peak_mib", "reference_bytes"]
wr("table_performance.csv", hdr, [[("%.4f" % x) if isinstance(x, float) else x for x in r] for r in prow])
S["performance"] = [dict(zip(hdr, r)) for r in prow]
# ------------------------------------------------------------------ E5 -----
par = []
for p in glob.glob(os.path.join(LOG, "E5_*", "parallel.csv")):
    par += rd(p)
W = defaultdict(list)
for r in par:
    W[int(r["workers"])].append(r)
if W:
    base = st.mean(float(r["verification_s"]) for r in W[min(W)])
    S["parallel"] = {w: {"mean_s": st.mean(float(r["verification_s"]) for r in rs),
                         "sd_s": st.stdev([float(r["verification_s"]) for r in rs]) if len(rs) > 1 else 0,
                         "speedup": base / st.mean(float(r["verification_s"]) for r in rs),
                         "sys_cpu_peak": max(float(r["sys_cpu_peak_pct"]) for r in rs),
                         "all_valid": all(r["valid"] == "1" for r in rs)} for w, rs in sorted(W.items())}
    wr("table_parallel.csv", ["workers", "mean_s", "sd_s", "speedup", "sys_cpu_peak_pct"],
       [[w, "%.4f" % v["mean_s"], "%.4f" % v["sd_s"], "%.2f" % v["speedup"], "%.0f" % v["sys_cpu_peak"]] for w, v in S["parallel"].items()])
dyn = []
for p in glob.glob(os.path.join(LOG, "E5_*", "dynamic.csv")):
    dyn += rd(p)
D = defaultdict(list)
for r in dyn:
    D[(r["operation"], r["structure"])].append(r)
S["dynamic"] = {"%s | %s" % k: {"mean_s": st.mean(float(r["seconds"]) for r in v),
                                "mean_records": st.mean(int(r["records_rehashed"]) for r in v)} for k, v in D.items()}
# ------------------------------------------------------------- ingestion ---
ing = glob.glob(os.path.join(LOG, "ING", "part1.csv"))
S["ingestion"] = rd(ing[0]) if ing else []
env = glob.glob(os.path.join(LOG, "ING", "part0.csv")) or glob.glob(os.path.join(LOG, "*", "part0.csv"))
S["environment"] = {r["field"]: r["value"] for r in rd(env[0])} if env else {}
json.dump(S, open(os.path.join(OUT, "summary.json"), "w"), indent=1, default=str)
# --------------------------------------------------------------- figures ---
try:
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 9, "font.family": "serif"})
    fig, ax = plt.subplots(1, 2, figsize=(6.8, 2.7))
    for m in MORDER:
        pts = [r for r in prow if r[2] == m]
        if pts:
            ax[0].errorbar([r[1] for r in pts], [r[4] for r in pts], [r[5] for r in pts], marker="o", ms=3, label=NAMES[m])
            ax[1].errorbar([r[1] for r in pts], [r[6] for r in pts], [r[7] for r in pts], marker="o", ms=3)
    for a, t in zip(ax, ["(a) Protection", "(b) Verification"]):
        a.set_xscale("log"); a.set_yscale("log"); a.set_xlabel("Number of records"); a.set_ylabel("Time (s)"); a.set_title(t)
    fig.legend(loc="lower center", ncol=3, fontsize=7, frameon=False); fig.tight_layout(rect=(0, 0.12, 1, 1))
    fig.savefig(os.path.join(OUT, "fig_time_vs_n.png"), dpi=300); plt.close(fig)
except ImportError:
    pass
print("Analysis written to", OUT)
print(json.dumps(S.get("overall", {}).get("bibdis", {}), indent=1))
