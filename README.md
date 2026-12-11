# BIBDIS

**BIBDIS: A Lightweight Blockchain-Inspired Framework for Row-Level Big Data Integrity and Analytics Authorization**

BIBDIS (Blockchain-Inspired Big Data Integrity Security) protects a dataset after it is ingested into Hadoop and verifies it before it is released to analytics. Each record is linked to the previous one with a keyed HMAC-SHA256 hash chain, and an external anchor (dataset, epoch, record count, chain head) is stored outside the data. If any record is changed, inserted, deleted, reordered, replayed or re-hashed without the key, verification fails, the first tampered record is reported, and analytics are blocked.

Scope: research phases 1–3 only:

```
Remote MySQL  --Sqoop-->  HDFS  -->  BIBDIS protect  -->  BIBDIS verify  -->  analytics AUTHORIZED / BLOCKED
```

This repository contains the scripts used for the experiments reported in the paper. Running them writes all results to CSV logs in `/bibdis_logs/` (see [Output logs](#output-logs-bibdis_logs)). The complete logs of the reported run are in [`bibdis_logs.tar.gz`](bibdis_logs.tar.gz) (extract with `tar xzf bibdis_logs.tar.gz`).

> The `archive1/` folder contains the original BIBDIS version (unkeyed SHA-256 chain). It is superseded by this version and kept for reference only.

## Files

| File | Run it? | Purpose |
|---|---|---|
| `bibdis_config.py` | No (edit) | Settings: database host/name/user, dataset names, paths, experiment design, host description |
| `bibdis_common.py` | No (imported) | Core library: canonicalization, keyed hash chain, anchor store, the 4 baseline methods, tamper scenarios, logging helpers |
| `bibdis_ingest.py` | Yes | Imports the MySQL tables into HDFS with Sqoop and creates the 100k / 1M subsets |
| `bibdis_protect.py` | Yes | Algorithm 1: builds the keyed chain and writes a new anchor (new epoch) |
| `bibdis_verify.py` | Yes | Algorithm 2: verifies the data and authorizes or blocks the analysis |
| `bibdis_experiment.py` | Yes | Runs experiments E1–E5 (`detection`, `perf`, `parallel`, or `all`) |
| `bibdis_analyze.py` | Yes | Reads all logs and writes the paper tables (CSV + `summary.json`) |

Keep all `.py` files in the same folder. `bibdis_config.py` and `bibdis_common.py` must keep their names because the other scripts import them. `bibdis_analyze.py` uses only the logs, so it can run on any computer with Python 3.

## Requirements

- Linux (tested on Ubuntu 24.04.4 LTS, ARM64)
- Python 3.12 (standard library only; `matplotlib` optional, for the figure in `bibdis_analyze.py`)
- Hadoop 2.10.2 (HDFS running), Sqoop 1.4.7, MySQL Connector/J 8.4.0, Java 11
- Network access from the machine to the MySQL server on port 3306, with the machine's public IP allowed on the server
- `speedtest-cli` (optional, records network speed in the environment log)

Run the scripts as root, because they write to `/dataset/bibdis`, `/bibdis_logs` and `/etc/bibdis`.

## Configuration

Edit `bibdis_config.py`:

- `DB_HOST`, `DB_NAME`, `DB_USER`: the source MySQL database. **No password is stored anywhere.** `bibdis_ingest.py` asks for it once (hidden input) and passes it to Sqoop through a temporary file in `/dev/shm` (permission 600) that is deleted when the script ends.
- `TABLES`: MySQL table → dataset name.
- `HOST_DESCRIPTION`: host hardware, OS and hypervisor (these can't be read from inside a VM).

Default locations (can be changed with environment variables):

| Item | Default | Variable |
|---|---|---|
| Working data | `/dataset/bibdis/<dataset>/` | `BIBDIS_DATA_DIR` |
| Logs | `/bibdis_logs/<session>/` | `BIBDIS_LOG_DIR` |
| Secret key (simulated KMS) | `/etc/bibdis/bibdis.key` | `BIBDIS_KEY_FILE` |
| Anchor store | `/etc/bibdis/anchors/<dataset>.json` | `BIBDIS_ANCHOR_DIR` |

The key is created automatically on first use (32 random bytes, permission 600). It is never written to the logs.

## How to run

Start Hadoop first (`start-all.sh`; `jps` should list NameNode, DataNode, SecondaryNameNode, ResourceManager and NodeManager). Run each step one at a time.

```bash
# 1. Ingestion (asks for the MySQL password once)
python3 bibdis_ingest.py

# 2. Pipeline demo: PASS -> tamper record 50 -> FAIL -> restore
python3 bibdis_protect.py stock100
python3 bibdis_verify.py stock100
sed -i '50s/^\([^,]*,[^,]*\),[^,]*/\1,999.0/' /dataset/bibdis/stock100/protected/part-h-00000
python3 bibdis_verify.py stock100
python3 bibdis_protect.py stock100

# 3. E1-E3: detection, adversarial attacks, baselines
python3 bibdis_experiment.py detection

# 4. E4: performance and scalability (keep the machine idle)
python3 bibdis_experiment.py perf

# 5. E5: parallel verification and dynamic updates
python3 bibdis_experiment.py parallel

# 6. Analysis
python3 bibdis_analyze.py
```

A single dataset can be repeated, for example `python3 bibdis_experiment.py detection stock100`. Re-running a session replaces that session's logs.

## Datasets

Synthetic stock records generated randomly by the authors (no real business data). Schema: `id`, `product_id`, `purchasing_price`, `quantity`, `stock_date`.

| Dataset | Records | Source |
|---|---|---|
| `stock100` | 125 | MySQL `table_stock100` |
| `stock20K` | 24,858 | MySQL `table_stock20K` |
| `stock4M_100k` | 100,000 | first 100,000 records (id order) of `table_stock4M` |
| `stock4M_1M` | 1,000,000 | first 1,000,000 records (id order) of `table_stock4M` |
| `stock4M` | 4,248,576 | MySQL `table_stock4M` |

## Experiments

| Exp. | Purpose | Datasets | Design | Log |
|---|---|---|---|---|
| E1 | Detection and localization | 125 / 24,858 / 100,000 | T0, N1, T1–T10 × 10 runs | `runs.csv` |
| E2 | Adaptive attacks | same | T11, T12 × 10 runs | `runs.csv` |
| E3 | Baseline comparison | same | same runs on 4 baselines | `runs.csv` |
| E4 | Performance and scalability | 24,858 / 100k / 1M / 4.25M | 5 methods × 5 repetitions, separate process each | `perf.csv` |
| E5 | Parallel verification and dynamic updates | 1M | 1/2/4 workers × 5; append, edit single chain, edit segmented × 5 | `parallel.csv`, `dynamic.csv` |

Scenarios: T0 no change; N1 benign reformatting of 1% of rows; T1 modify; T2 insert; T3 delete; T4 swap; T5 corrupt value; T6 modify 2–10 rows; T7 price + 0.01; T8 timestamp + 1 s; T9 append; T10 truncate 1–5 rows; T11 replay of an older protected version with its reference; T12 modify a row and rewrite the stored reference (without the key). Tamper positions are drawn at random per run.

Baselines: CRC32 over 512-byte chunks (HDFS-style), per-row SHA-256, SHA-256 Merkle tree with anchored root, and the unkeyed chain of the original BIBDIS.

Metrics (each run scored 1/0): DR = detected tampered runs / tampered runs; LA = correctly localized runs / tampered runs with a defined position; AA = runs with the correct decision / all runs; FPR = benign runs flagged / benign runs; throughput = n / verification time.

## Reproducibility

- Master seed `20261208`. Each run's seed is the first 4 bytes of SHA-256(master seed | dataset | scenario | run), so the same tamper positions are produced on every machine.
- All values are written automatically to CSV logs; nothing is entered by hand.
- Each session also records its environment (`part0.csv`): host, guest OS, kernel, CPU count, memory, disk, Java, Hadoop, Sqoop, Connector/J and Python versions.
- Timings in E4 and E5 depend on the hardware.

## Output logs (`/bibdis_logs/`)

Each session writes its own folder:

| Folder | Contents |
|---|---|
| `ING/` | Environment (`part0.csv`), import results (`part1.csv`), Sqoop logs |
| `E1-E3_S01_stock100/`, `E1-E3_S02_stock20K/`, `E1-E3_S03_stock4M_100k/` | `runs.csv` (one row per run and method), `summary.csv`, `part0.csv`, `part1.csv`, `console.log` |
| `E4_S01/` | `perf.csv`, `part0.csv`, `console.log` |
| `E5_S01/` | `parallel.csv`, `dynamic.csv`, `part0.csv`, `console.log` |
| `analysis/` | Paper tables (`table_*.csv`) and `summary.json` |

## Results of the reported run (9 Dec 2026)

All logs of this run are in `bibdis_logs.tar.gz`; the tables below are from `bibdis_logs/analysis/`.

Environment: MacBook Air M4 (16 GB, macOS Tahoe 26.3.1), UTM 4.7.5, Ubuntu 24.04.4 LTS ARM64 VM (4 vCPU, 8 GB RAM, 64 GB disk), Hadoop 2.10.2, Sqoop 1.4.7, Python 3.12.3. 2,230 runs in total (2,100 E1–E3 verifications, 100 E4 measurements, 30 E5 measurements).

**E1–E3 (420 runs per method):**

| Method | DR T1–T10 | DR T11 replay | DR T12 regen | LA all | FPR N1 | AA |
|---|---|---|---|---|---|---|
| CRC32 (512-byte chunks) | 100 | 0 | 0 | 90.91 | 100 | 78.57 |
| Per-row SHA-256 | 100 | 0 | 0 | 90.91 | 0 | 85.71 |
| Merkle tree (SHA-256) | 100 | 100 | 100 | 90.91 | 0 | 100 |
| Unkeyed chain (original BIBDIS) | 100 | 0 | 0 | 90.91 | 100 | 78.57 |
| **BIBDIS (keyed chain + anchor)** | **100** | **100** | **100** | **100** | **0** | **100** |

**E4 (4,248,576 records, mean of 5):** BIBDIS protection 9.28 s, verification 9.60 s (about 442,000 records/s, linear in n), peak memory 148 MiB, reference 32 bytes per record.

**E5 (1,000,000 records):** verification 2.21 s with 1 worker, 1.25 s with 2 (1.77×), 0.67 s with 4 (3.29×). Append about 1.8 µs; editing one record re-hashes on average 343,151 records in a single chain (0.72 s) and 55,821 in a segmented chain (0.12 s).

## Security notes

- The secret key and the anchors are stored outside the data directory (`/etc/bibdis`). In production, the key should be held in a key management service and the anchor in an append-only store.
- Changes made before or during import (at the source database or in transit) are out of scope; the JDBC connection is assumed to be protected (for example with TLS).
- Do not commit the key file, anchor files, passwords or `/dataset` data to the repository.

## Citation

If you use this code, please cite the BIBDIS paper (citation details will be added after publication).
