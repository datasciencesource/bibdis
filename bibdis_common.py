#!/usr/bin/env python3
"""BIBDIS v2 core: canonicalization, keyed hash chain, anchor, baselines, streaming verification,
tamper scenarios and logging helpers. Python 3.12 standard library only."""
import array, csv, glob, hashlib, hmac, json, os, platform, random, re, secrets, shutil, subprocess
import sys, threading, time, zlib
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
import bibdis_config as CFG

# =============================================================================
# Data files (Sqoop text output: comma-delimited, one record per line)
# =============================================================================
def raw_dir(ds):
    return os.path.join(CFG.DATA_DIR, ds, "raw")

def part_files(ds, kind="m"):
    d = raw_dir(ds) if kind == "m" else os.path.join(CFG.DATA_DIR, ds, "protected")
    return sorted(glob.glob(os.path.join(d, "part-%s-*" % kind)))

def stream_rows(ds):
    """Yields field lists in stored order (part files sorted, lines in order)."""
    for f in part_files(ds):
        with open(f, encoding="utf-8", errors="replace") as inf:
            for line in inf:
                line = line.rstrip("\r\n")
                if line:
                    yield line.split(",")

def load_rows(ds):
    return list(stream_rows(ds))

def count_rows(ds):
    return sum(1 for _ in stream_rows(ds))

def serialize(fields):
    return (",".join(fields) + "\n").encode("utf-8", "replace")

# =============================================================================
# Canonicalization, Eq. (1): schema-based, length-prefixed (unambiguous)
# =============================================================================
def _c_int_slow(s):
    try:
        d = Decimal(s)
        if d.is_finite() and d == d.to_integral_value():
            return "i" + str(int(d))
    except (InvalidOperation, ValueError):
        pass
    return "!" + s

def _c_int(s):
    s = s.strip()
    if s.isdigit() and s.isascii():
        return "i" + (s.lstrip("0") or "0")
    return _c_int_slow(s)

def _c_dec_slow(s):
    try:
        d = Decimal(s)
        if d.is_finite():
            t = format(d.normalize(), "f")
            return "d" + ("0" if t in ("-0", "0") else t)
    except (InvalidOperation, ValueError):
        pass
    return "!" + s

def _c_dec(s):
    s = s.strip()
    neg = s[:1] == "-"
    body = s[1:] if neg else s
    a, dot, b = body.partition(".")
    if a.isdigit() and a.isascii() and (not dot or (b.isdigit() and b.isascii())):
        a = a.lstrip("0") or "0"; b = b.rstrip("0")
        t = a + ("." + b if b else "")
        if t == "0":
            return "d0"
        return "d" + ("-" if neg else "") + t
    return _c_dec_slow(s)

def _c_ts(s):
    s = s.strip()
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return "!" + s
    if len(s) == 19 and s[10] == " " and d.microsecond == 0 and d.tzinfo is None:
        return "t" + s[:10] + "T" + s[11:]
    return "t" + d.isoformat(timespec="seconds")

SCHEMA = (_c_int, _c_int, _c_dec, _c_dec, _c_ts)   # id, product_id, purchasing_price, quantity, stock_date

def canon(fields):
    """C_i = Canon(R_i). Values come from comma-split Sqoop lines, so no value contains ','
    and the comma-joined form is unambiguous; the field count is part of the encoding."""
    if len(fields) == 5:
        return ("%s,%s,%s,%s,%s" % (_c_int(fields[0]), _c_int(fields[1]), _c_dec(fields[2]),
                                    _c_dec(fields[3]), _c_ts(fields[4]))).encode("utf-8", "replace")
    return ("#%d," % len(fields) + ",".join("!" + v for v in fields)).encode("utf-8", "replace")

# =============================================================================
# Key (simulated KMS) and anchor store
# =============================================================================
def load_key(create=True):
    kf = CFG.KEY_FILE
    if not os.path.exists(kf):
        if not create:
            sys.exit("[FAIL] Key file not found: %s" % kf)
        os.makedirs(os.path.dirname(kf), exist_ok=True)
        with open(kf, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(kf, 0o600)
    return bytes.fromhex(open(kf).read().strip())

def anchor_file(ds):
    return os.path.join(CFG.ANCHOR_DIR, "%s.json" % ds)

def read_anchor(ds):
    p = anchor_file(ds)
    if not os.path.exists(p):
        return None
    return json.load(open(p))[-1]

def append_anchor(ds, epoch, n, head):
    os.makedirs(CFG.ANCHOR_DIR, exist_ok=True)
    p = anchor_file(ds)
    hist = json.load(open(p)) if os.path.exists(p) else []
    a = {"dataset_id": ds, "epoch": epoch, "n": n, "head": head.hex(),
         "created": datetime.now().isoformat(timespec="seconds")}
    hist.append(a)
    json.dump(hist, open(p, "w"), indent=1)
    os.chmod(p, 0o600)
    return a

def tag(ds, epoch):
    return ("BIBDIS-v2|%s|%d|" % (ds, epoch)).encode()

# =============================================================================
# Methods: BIBDIS v2 and four baselines. All stream over field lists.
# verify() returns (detected, L, chunk_rows, observed_digest)
# =============================================================================
H = hashlib.sha256

class BIBDIS:
    key, name = "bibdis", "BIBDIS (keyed chain + anchor)"
    keyed, anchored, level = True, True, "row"
    def build(self, rows, ctx):
        k, t, ref, prev, n = ctx["key"], tag(ctx["ds"], ctx["epoch"]), bytearray(), None, 0
        dg = hmac.digest
        for f in rows:
            c = canon(f)
            prev = dg(k, t + c, "sha256") if prev is None else dg(k, c + prev, "sha256")
            ref += prev; n += 1
        return ref, {"ds": ctx["ds"], "epoch": ctx["epoch"], "n": n, "head": bytes(prev or b"")}
    def verify(self, rows, ref, anchor, ctx):
        k, t, prev, L, i = ctx["key"], tag(anchor["ds"], anchor["epoch"]), None, None, 0
        nref = len(ref) // 32; dg = hmac.digest
        for f in rows:
            c = canon(f)
            prev = dg(k, t + c, "sha256") if prev is None else dg(k, c + prev, "sha256")
            if L is None and (i >= nref or prev != ref[i * 32:i * 32 + 32]):
                L = i + 1
            i += 1
        if L is None and i < nref:
            L = i + 1
        valid = L is None and i == anchor["n"] and prev == anchor["head"]
        return (not valid), L, None, (prev or b"").hex()[:16]
    def attacker_rebuild(self, rows, ctx, ref, p):
        """Adaptive attacker without K: keeps valid prefix, recomputes the rest with a guessed key."""
        g = os.urandom(32); out = bytearray(ref[:(p - 1) * 32]); prev = bytes(out[-32:]) if p > 1 else None
        t = tag(ctx["ds"], ctx["epoch"])
        for f in rows[p - 1:]:
            c = canon(f)
            prev = hmac.digest(g, t + c, "sha256") if prev is None else hmac.digest(g, c + prev, "sha256")
            out += prev
        return out
    def ref_bytes(self, ref, anchor):
        return len(ref)

class ChainV1:
    """Original BIBDIS design (bebdis_encryption.py): unkeyed SHA-256 over raw fields joined by '|'
    plus the previous hex hash; reference stored next to the data, no anchor."""
    key, name = "v1chain", "Unkeyed chain (original BIBDIS)"
    keyed, anchored, level = False, False, "row"
    @staticmethod
    def _h(f, prev):
        s = "|".join(f)
        if prev:
            s += "|" + prev
        return H(s.encode("utf-8", "replace")).hexdigest()
    def build(self, rows, ctx):
        ref, prev = bytearray(), None
        for f in rows:
            prev = self._h(f, prev); ref += bytes.fromhex(prev)
        return ref, None
    def verify(self, rows, ref, anchor, ctx):
        prev, L, i, nref = None, None, 0, len(ref) // 32
        for f in rows:
            prev = self._h(f, prev)
            if L is None and (i >= nref or bytes.fromhex(prev) != ref[i * 32:i * 32 + 32]):
                L = i + 1
            i += 1
        if L is None and i < nref:
            L = i + 1
        return L is not None, L, None, (prev or "")[:16]
    def attacker_rebuild(self, rows, ctx, ref, p):
        return self.build(rows, ctx)[0]
    def ref_bytes(self, ref, anchor):
        return len(ref)

class PerRowSHA:
    key, name = "rowsha", "Per-row SHA-256"
    keyed, anchored, level = False, False, "row"
    def build(self, rows, ctx):
        ref = bytearray()
        for f in rows:
            ref += H(canon(f)).digest()
        return ref, None
    def verify(self, rows, ref, anchor, ctx):
        L, i, nref = None, 0, len(ref) // 32
        for f in rows:
            if L is None and (i >= nref or H(canon(f)).digest() != ref[i * 32:i * 32 + 32]):
                L = i + 1
            i += 1
        if L is None and i < nref:
            L = i + 1
        return L is not None, L, None, ""
    def attacker_rebuild(self, rows, ctx, ref, p):
        return self.build(rows, ctx)[0]
    def ref_bytes(self, ref, anchor):
        return len(ref)

def _merkle_levels(leaves):
    lv = [leaves]
    while len(lv[-1]) > 32:
        p, nxt = lv[-1], bytearray()
        m = len(p) // 32
        for j in range(0, m - 1, 2):
            nxt += H(b"\x01" + p[j * 32:j * 32 + 64]).digest()
        if m % 2:
            nxt += p[(m - 1) * 32:m * 32]
        lv.append(nxt)
    return lv

class Merkle:
    key, name = "merkle", "Merkle tree (SHA-256)"
    keyed, anchored, level = False, True, "row"
    def build(self, rows, ctx):
        leaves = bytearray()
        n = 0
        for f in rows:
            leaves += H(b"\x00" + canon(f)).digest(); n += 1
        lv = _merkle_levels(leaves)
        return lv, {"root": bytes(lv[-1][:32]), "n": n}
    def verify(self, rows, ref, anchor, ctx):
        stored = ref[0]; nref = len(stored) // 32
        leaves, L, i = bytearray(), None, 0
        for f in rows:
            h = H(b"\x00" + canon(f)).digest(); leaves += h
            if L is None and (i >= nref or h != stored[i * 32:i * 32 + 32]):
                L = i + 1
            i += 1
        if L is None and i < nref:
            L = i + 1
        root = bytes(_merkle_levels(leaves)[-1][:32]) if leaves else b""
        anchor_bad = root != anchor["root"] or i != anchor["n"]
        return (L is not None or anchor_bad), L, None, root.hex()[:16]
    def attacker_rebuild(self, rows, ctx, ref, p):
        return self.build(rows, ctx)[0]
    def ref_bytes(self, ref, anchor):
        return sum(len(x) for x in ref)

class CRC32Chunks:
    """HDFS-style checksum: CRC over each 512-byte chunk of the stored file bytes (zlib CRC32)."""
    key, name = "crc32", "CRC32 (512-byte chunks)"
    keyed, anchored, level = False, False, "chunk"
    CH = 512
    def _chunks(self, rows):
        """Yields (crc, first_row, last_row, is_last_partial)."""
        buf = bytearray(); spans = []; idx = 0
        for f in rows:
            idx += 1; b = serialize(f); start = len(buf); buf += b; spans.append([idx, start, len(buf)])
            while len(buf) >= self.CH:
                first = spans[0][0]; last = max(s[0] for s in spans if s[1] < self.CH)
                yield zlib.crc32(buf[:self.CH]), first, last, False
                del buf[:self.CH]
                for s in spans:
                    s[1] -= self.CH; s[2] -= self.CH
                spans = [s for s in spans if s[2] > 0]
        if buf:
            yield zlib.crc32(buf), spans[0][0], idx + 1, True
    def build(self, rows, ctx):
        ref = array.array("I")
        for c, *_ in self._chunks(rows):
            ref.append(c)
        return ref, None
    def verify(self, rows, ref, anchor, ctx):
        k = 0; hit = None; last_rows = None
        for c, a, b, partial in self._chunks(rows):
            if hit is None and (k >= len(ref) or c != ref[k]):
                hit = (a, b)
            last_rows = (a, b); k += 1
        if hit is None and k != len(ref):
            b = last_rows[1] if last_rows else 1
            hit = (b, b + 1)
        return hit is not None, None, hit, ""
    def attacker_rebuild(self, rows, ctx, ref, p):
        return self.build(rows, ctx)[0]
    def ref_bytes(self, ref, anchor):
        return 4 * len(ref)

METHODS = [CRC32Chunks(), PerRowSHA(), Merkle(), ChainV1(), BIBDIS()]
METHOD_BY_KEY = {m.key: m for m in METHODS}

# =============================================================================
# Scenarios (positions are 1-based); rows are field lists of strings
# =============================================================================
SCEN = {
    "T0": ("Baseline (no change)", "none"),
    "N1": ("Benign reformatting (1% of rows)", "none"),
    "T1": ("Record modification", "data-only"),
    "T2": ("Record insertion", "data-only"),
    "T3": ("Record deletion", "data-only"),
    "T4": ("Record reordering (swap)", "data-only"),
    "T5": ("Value corruption", "data-only"),
    "T6": ("Multiple modifications (2-10 rows)", "data-only"),
    "T7": ("Field-level change (price + 0.01)", "data-only"),
    "T8": ("Timestamp tampering (+1 s)", "data-only"),
    "T9": ("Tail append", "data-only"),
    "T10": ("Tail truncation (1-5 rows)", "data-only"),
    "T11": ("Replay of older protected version", "adaptive"),
    "T12": ("Modification + reference regeneration", "adaptive"),
}
ORDER = ["T0", "N1", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9", "T10", "T11", "T12"]
BENIGN = {"T0", "N1"}

def _fmt_num(x):
    return repr(float(x))          # Java-like "5.0", "-2.0", "0.25"

def _new_qty(f, rng):
    q = f[3]
    while True:
        nq = _fmt_num(rng.randint(1, 600))
        if canon([f[0], f[1], f[2], nq, f[4]]) != canon(f):
            return [f[0], f[1], f[2], nq, f[4]]

def _new_row(rng, rid):
    d = datetime(2024, 1, 1) + timedelta(days=rng.randint(0, 1095))
    return [str(rid), str(rng.randint(9, 8805)), _fmt_num(rng.randint(1, 2500) / 4),
            _fmt_num(rng.randint(1, 600)), d.strftime("%Y-%m-%d %H:%M:%S")]

def tamper(rows, scen, rng):
    """Returns (tampered_rows, positions, expected_L)."""
    n = len(rows); t = list(rows)
    if scen == "T0":
        return t, [], None
    if scen == "N1":
        ps = sorted(rng.sample(range(1, n + 1), max(1, n // 100)))
        for p in ps:
            f = t[p - 1]
            price = f[2] + "0" if "." in f[2] else f[2] + ".00"
            qty = f[3][:-2] if f[3].endswith(".0") else f[3] + "0" if "." in f[3] else f[3]
            t[p - 1] = [" " + f[0], f[1] + " ", price, qty, f[4] + " "]
        return t, ps, None
    if scen in ("T1", "T12"):
        p = rng.randint(1, n); t[p - 1] = _new_qty(t[p - 1], rng); return t, [p], p
    if scen == "T2":
        p = rng.randint(1, n); t.insert(p - 1, _new_row(rng, 90_000_000 + rng.randint(0, 9_999_999))); return t, [p], p
    if scen == "T3":
        p = rng.randint(1, n); del t[p - 1]; return t, [p], p
    if scen == "T4":
        i, j = sorted(rng.sample(range(1, n + 1), 2)); t[i - 1], t[j - 1] = t[j - 1], t[i - 1]; return t, [i, j], i
    if scen == "T5":
        p = rng.randint(1, n); f = t[p - 1]
        t[p - 1] = [f[0], f[1], rng.choice(["N/A", "", "NULL", "1e+999x", "#####"]), f[3], f[4]]; return t, [p], p
    if scen == "T6":
        k = rng.randint(2, min(10, n)); ps = sorted(rng.sample(range(1, n + 1), k))
        for p in ps:
            t[p - 1] = _new_qty(t[p - 1], rng)
        return t, ps, ps[0]
    if scen == "T7":
        p = rng.randint(1, n); f = t[p - 1]
        t[p - 1] = [f[0], f[1], str(Decimal(f[2]) + Decimal("0.01")), f[3], f[4]]; return t, [p], p
    if scen == "T8":
        p = rng.randint(1, n); f = t[p - 1]
        ts = (datetime.fromisoformat(f[4].strip()) + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
        t[p - 1] = [f[0], f[1], f[2], f[3], ts]; return t, [p], p
    if scen == "T9":
        t.append(_new_row(rng, 90_000_000 + rng.randint(0, 9_999_999))); return t, [n + 1], n + 1
    if scen == "T10":
        k = rng.randint(1, min(5, n - 1)); del t[n - k:]; return t, list(range(n - k + 1, n + 1)), n - k + 1
    raise ValueError(scen)

def run_seed(ds, scen, run):
    s = "%d|%s|%s|%d" % (CFG.MASTER_SEED, ds, scen, run)
    return int.from_bytes(H(s.encode()).digest()[:4], "big")

# =============================================================================
# Environment record (Part 0), console tee, CPU sampler, Sqoop helpers
# =============================================================================
def sh(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except Exception as e:
        return "ERROR: %s" % e

def first_line_matching(text, pat):
    for ln in text.splitlines():
        if re.search(pat, ln):
            return ln.strip()
    return ""

def environment(net=True):
    e = {"host": CFG.HOST_DESCRIPTION}
    e["guest_os"] = first_line_matching(sh("lsb_release -d"), "Description").replace("Description:", "").strip()
    e["kernel"] = platform.release(); e["arch"] = platform.machine()
    e["vcpu"] = os.cpu_count()
    try:
        e["mem_total"] = first_line_matching(open("/proc/meminfo").read(), "MemTotal").split(":")[1].strip()
    except OSError:
        e["mem_total"] = ""
    du = shutil.disk_usage("/"); e["disk_free_gb"] = round(du.free / 2**30, 1)
    e["java"] = first_line_matching(sh("java -version"), "version")
    e["hadoop"] = first_line_matching(sh("hadoop version"), r"^Hadoop")
    e["sqoop"] = first_line_matching(sh("sqoop version"), r"^Sqoop \d")
    jars = glob.glob("/usr/local/sqoop/lib/mysql-connector*.jar")
    e["connector_j"] = os.path.basename(jars[0]) if jars else ""
    e["python"] = sys.version.split()[0]
    e["gpu"] = "not used (no dedicated GPU)"
    e["db"] = "%s / %s" % (CFG.DB_HOST, CFG.DB_NAME)
    if net:
        p = sh("ping -c 20 %s" % CFG.DB_HOST, timeout=60)
        e["ping_db"] = first_line_matching(p, "rtt|round-trip") + " | " + first_line_matching(p, "packet loss")
        s = sh("speedtest-cli --simple", timeout=120)
        e["speedtest"] = " ".join(s.split()) if "Download" in s else "not available"
    e["master_seed"] = CFG.MASTER_SEED
    return e

class Tee:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8"); self.o = sys.__stdout__
    def write(self, s):
        self.o.write(s); self.f.write(s)
    def flush(self):
        self.o.flush(); self.f.flush()

class CpuSampler:
    """Process CPU (%) sampled every 0.25 s; 100% = one full core. mode='system' samples all CPUs."""
    def __init__(self, mode="process", interval=0.25):
        self.mode, self.iv, self.samples, self._stop = mode, interval, [], threading.Event()
    def _read(self):
        if self.mode == "process":
            t = os.times(); return t.user + t.system, time.perf_counter()
        v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        return v[0] + v[1] + v[2] + v[5] + v[6] + v[7], sum(v)
    def _loop(self):
        a = self._read()
        while not self._stop.wait(self.iv):
            b = self._read()
            if b[1] > a[1]:
                ratio = (b[0] - a[0]) / (b[1] - a[1])
                self.samples.append(self._cap(100 * ratio * (os.cpu_count() if self.mode == "system" else 1)))
            a = b
    def _cap(self, v):
        """CPU time is counted in 10 ms ticks, so very short intervals can exceed the
        physical limit; cap at 100% per process (single-threaded) or 100% x vCPUs (system)."""
        return max(0.0, min(v, 100.0 * (os.cpu_count() if self.mode == "system" else 1)))
    def __enter__(self):
        self.t0 = self._read(); self.th = threading.Thread(target=self._loop, daemon=True); self.th.start(); return self
    def __exit__(self, *a):
        self._stop.set(); self.th.join(); t1 = self._read()
        self.mean = self._cap(100 * (t1[0] - self.t0[0]) / max(1e-9, (t1[1] - self.t0[1])) * (os.cpu_count() if self.mode == "system" else 1))
        self.peak = max(self.samples) if self.samples else self.mean

def write_csv(path, rows, header=None):
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new and header:
            w.writerow(header)
        w.writerows(rows)
