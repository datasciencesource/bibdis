#!/usr/bin/env python3
"""BIBDIS v2 lab configuration. Edit this block only.
No password is stored here: it is typed at runtime (hidden input)."""
import os

# ---- Phase 1: remote MySQL source -------------------------------------------
DB_HOST = "69.175.69.34"
DB_NAME = "sumrachna_hd"
DB_USER = "sumrachna_hd"

# MySQL table -> dataset name used by BIBDIS
TABLES = {
    "table_stock100": "stock100",      # 125 records  (paper's base dataset)
    "table_stock20K": "stock20K",      # 24,858 records
    "table_stock4M":  "stock4M",       # 4,248,576 records
}
SPLIT_TABLES = {"table_stock4M": 4}    # Sqoop mappers (-m) for large tables; others use -m 1
SUBSETS = {                            # first-n-row subsets cut from stock4M (in id order)
    "stock4M_100k": ("stock4M", 100_000),
    "stock4M_1M":   ("stock4M", 1_000_000),
}

# ---- Phases 2-3: Sqoop + HDFS + local working copies ------------------------
HDFS_BASE = "/bibdis"                                   # /bibdis/<table>/raw, /bibdis/<dataset>/protected
DATA_DIR = os.environ.get("BIBDIS_DATA_DIR", "/dataset/bibdis")   # /dataset/bibdis/<dataset>/raw/part-m-*
LOG_DIR = os.environ.get("BIBDIS_LOG_DIR", "/bibdis_logs")
KEY_FILE = os.environ.get("BIBDIS_KEY_FILE", "/etc/bibdis/bibdis.key")     # simulated KMS (outside data dir)
ANCHOR_DIR = os.environ.get("BIBDIS_ANCHOR_DIR", "/etc/bibdis/anchors")    # external anchor store

# ---- Host description (cannot be read from inside the VM: fill in once) -----
HOST_DESCRIPTION = "MacBook Air M4, 16 GB RAM, ARM64; macOS Tahoe 26.3.1; UTM 4.7.5"

# ---- Experiment design ------------------------------------------------------
MASTER_SEED = 20261208
RUNS = 10                                               # runs per scenario per dataset (E1-E3)
DETECTION_SETS = ["stock100", "stock20K", "stock4M_100k"]          # E1-E3
PERF_SETS = ["stock20K", "stock4M_100k", "stock4M_1M", "stock4M"]  # E4
PERF_REPS = int(os.environ.get("BIBDIS_REPS", 5))
PARALLEL_SET = "stock4M_1M"                             # E5
SEGMENT_ROWS = 65_536
WORKERS = [1, 2, 4]
E5_REPS = int(os.environ.get("BIBDIS_REPS", 5))
