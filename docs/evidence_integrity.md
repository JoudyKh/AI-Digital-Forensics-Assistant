# Evidence Integrity Layer
> **ملخص سريع:** الداتا تحت `data/` هي أدلة رقمية ثابتة (read-only). كل ملف
> بينختم ببصمة SHA-256 بقاعدة بيانات PostgreSQL، وكل قراءة له لازم تمر أولاً
> بفحص يقارن الملف الحالي مع بصمته المسجلة. لو الملف اتغيّر، القراءة بترفض
> فوراً ('TamperedEvidenceError') وينسجل الحادث تلقائياً بسجل append-only ما
> حدا يقدر يعدله أو يمسحه (محمي بـ triggers على مستوى قاعدة البيانات نفسها).
>
> التشغيل: `init` (إنشاء الجداول) → `register` (ختم الملفات) → استخدام
> `read_csv`/`open_evidence` من `forensics` بدل القراءة المباشرة. للتحقق
> السريع: `verify --mode quick`؛ وللنتائج الرسمية لازم فحص `full` كامل.

The dataset under `data/` is **evidence**. It is never modified, never written
to, and never read directly. Every access goes through a verification step that
compares the file against a sealed cryptographic fingerprint stored in
PostgreSQL.

## Design

| Component | Role |
|---|---|
| `evidence.evidence_files` | One immutable row per file: SHA-256, MD5, size, filesystem timestamps, who sealed it and when. |
| `evidence.integrity_checks` | Append-only chain-of-custody log: every verification, its result, the recomputed hash, and *why* the file was accessed. |
| `evidence.v_evidence_status` | Per-file overview: `INTACT` / `COMPROMISED` / `NEVER VERIFIED`. |
| `evidence.v_incidents` | Every non-`OK` check, newest first. |

Three database triggers enforce the forensic guarantees:

1. **`trg_protect_sealed_evidence`** — a sealed row's `sha256`, `md5`,
   `size_bytes`, path and `registered_at` cannot be updated, and the row cannot
   be deleted. Rewriting history is impossible without an explicit unseal.
2. **`trg_forbid_log_mutation`** — `integrity_checks` rejects every `UPDATE` and
   `DELETE`. The custody log is append-only.
3. **`trg_sync_last_check`** — maintains the `last_status` / `last_verified_at` /
   `verify_count` cache on `evidence_files`.

## Setup

Copy `.env.example` to `.env` and fill in `PGPASSWORD`, then run
[`src/evidence_registry.ipynb`](../src/evidence_registry.ipynb) — it walks
through the whole system with an explanation of every step, and its first two
sections do the one-time setup:

```python
db.apply_schema()        # create schema + tables + triggers + views
registry.register_all()  # hash and seal everything under data/
```

Both are idempotent: re-running them changes nothing.

`register_all` skips `.ipynb`, `.dvc`, `.pyc` and dotfiles: those live under
`data/` but are working artefacts, not evidence, and sealing them would produce
a false `TAMPERED` alarm the first time they legitimately change.

Verify the whole mechanism end to end (runs in a temp directory, never touches
real evidence):

```bash
python tests/test_tamper_detection.py
```

## Daily use

```python
registry.verify_file("r4.2/logon.csv", purpose="logon timeline", case_ref="CASE-001")
registry.verify_all(mode="full")     # full re-hash of every registered file
registry.verify_all(mode="quick")    # size-only sweep
```

`verify_file` raises `TamperedEvidenceError` on failure; `verify_all` never
raises and returns a summary dict keyed by status, so one bad file does not
abort the sweep.

Measured on this dataset (100 files, 15 GB): a full re-hash of everything takes
about 70 seconds; a `quick` sweep takes under a second.

## Reading evidence from code

Never call `pd.read_csv` on a path under `data/`. Use the guarded helpers:

```python
import sys; sys.path.insert(0, "src")
from forensics import read_csv, open_evidence

# small file -> straight to a DataFrame, verified first
logon = read_csv("r4.2/logon.csv", purpose="logon timeline", case_ref="CASE-001")

# 14 GB file -> verified once, then streamed in chunks
for chunk in read_csv("r4.2/http.csv", purpose="URL triage", chunksize=1_000_000):
    ...

# raw handle, read-only (write modes are rejected)
with open_evidence("r4.2/readme.txt", "r", encoding="utf-8") as fh:
    print(fh.read())
```

If the file was altered, nothing is returned — a `TamperedEvidenceError` is
raised and the incident is already in `evidence.integrity_checks`.

Because a full re-hash of `http.csv` (14 GB) takes minutes, exploratory work can
use `verify_mode="quick"` (size + registry check). Any result that will appear
in a report must be produced from a `full` verification.

## Useful queries

```sql
-- current state of all evidence
SELECT * FROM evidence.v_evidence_status;

-- full custody trail for one file
SELECT c.checked_at, c.status, c.purpose, c.checked_by, c.duration_ms
  FROM evidence.integrity_checks c
  JOIN evidence.evidence_files f ON f.id = c.file_id
 WHERE f.relative_path = 'r4.2/logon.csv'
 ORDER BY c.checked_at DESC;

-- anything that ever failed
SELECT * FROM evidence.v_incidents;

-- files not verified in the last 7 days
SELECT relative_path, last_verified_at
  FROM evidence.evidence_files
 WHERE last_verified_at IS NULL OR last_verified_at < now() - interval '7 days';
```
