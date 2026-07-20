"""Evidence registry: seal, verify, and safely read forensic evidence files.

Typical use from a notebook or analysis script::

    from forensics import read_csv
    df = read_csv("r4.2/logon.csv", purpose="logon timeline for case CASE-001")

``read_csv`` re-hashes the file first; if the fingerprint moved, it raises
``TamperedEvidenceError`` and the incident is recorded in the custody log.
"""
# =============================================================================
# ملخص -- كيف بيشتغل هاد الملف
# -----------------------------------------------------------------------------
# ١. _resolve
#    بتاخد أي مسار (نسبي أو مطلق) وبتتأكد إنه فعلاً جوا مجلد الأدلة (DATA_ROOT).
#    لو المسار برا المجلد (مثلاً محاولة هروب بـ ../../)، بترمي ValueError فوراً.
#
# ٢. register_file / register_all (التسجيل / الختم)
#    بتحسب بصمة (SHA-256 + MD5) لملف جديد وبتسجلها بقاعدة البيانات.
#    لو الملف مسجل من قبل، بترجعه متل ما هو بدون أي تعديل -- هيك ما حدا
#    يقدر "يعيد ختم" ملف بعد ما يتعدل ويستبدل بصمته القديمة بوحدة جديدة.
#
# ٣. verify_file (التحقق)
#    بتعيد حساب الهاش وبتقارنه مع البصمة المسجلة:
#      - فحص سريع أول: لو الحجم تغيّر، بتوقف فوراً (SIZE_MISMATCH) بدون
#        ما تحسب هاش كامل لملف عملاق.
#      - mode="quick": بتكتفي بفحص الحجم بس (أسرع، أقل دقة).
#      - mode="full" (الافتراضي): بتحسب SHA-256 كامل وتقارنه -- لو مختلف
#        بترجع TAMPERED.
#    كل نتيجة (نجحت أو فشلت) بتنكتب بسجل الحراسة (integrity_checks).
#    افتراضياً بترمي Exception عند أي مشكلة (تلاعب/حجم مختلف/ملف مفقود).
#
# ٤. verify_all
#    بتفحص كل الملفات المسجلة دفعة وحدة بدون ما تتوقف عند أول مشكلة،
#    وبترجع ملخص مصنّف حسب الحالة (OK, TAMPERED, MISSING, ...).
#
# ٥. open_evidence / read_csv (القراءة المحمية -- الطريقة الوحيدة المسموحة)
#    - بترفض أي محاولة فتح بوضع كتابة (w/a/+) -- الأدلة read-only دايماً.
#    - بتتحقق من البصمة *قبل* ما ترجع أي بيانات -- لو في تلاعب، بتاخد
#      error قبل ما توصلك أي صف، مش بعدين.
#    - read_csv بتدعم chunksize/nrows للملفات الضخمة وبترجع pandas DataFrame.
#
# الخلاصة: هاد الملف هو البوابة الوحيدة المفروض تستخدمها لقراءة الأدلة --
# أي قراءة بتمر من هون بتتحقق أولاً إنه الملف لسا سليم بنفس اللحظة.
# =============================================================================

import socket
import time
from pathlib import Path, PurePosixPath

from . import db
from .config import DATA_ROOT, EXCLUDE_PATTERNS, EXCLUDE_SUFFIXES
from .errors import MissingEvidenceError, TamperedEvidenceError, UnregisteredEvidenceError
from .hashing import file_metadata, hash_file

HOSTNAME = socket.gethostname()


# ---------------------------------------------------------------------------
# path helpers
# ---------------------------------------------------------------------------
def _resolve(path):
    """Accept a path relative to data/ or an absolute path; return both forms."""
    p = Path(path)
    absolute = p if p.is_absolute() else (DATA_ROOT / p)
    absolute = absolute.resolve()
    try:
        relative = absolute.relative_to(DATA_ROOT.resolve())
    except ValueError:
        raise ValueError(
            "{} is outside the evidence root {}".format(absolute, DATA_ROOT)
        )
    return absolute, PurePosixPath(*relative.parts).as_posix()


def _classify(relative_path):
    """Split ``r4.2/LDAP/2010-01.csv`` into dataset ``r4.2`` and category ``LDAP``."""
    parts = PurePosixPath(relative_path).parts
    dataset = parts[0] if len(parts) > 1 else "(root)"
    category = parts[1] if len(parts) > 2 else "(root)"
    return dataset, category


def iter_evidence_files(root=None):
    """Yield every evidence file under *root* (default: ``data/``), sorted."""
    root = Path(root) if root else DATA_ROOT
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name in EXCLUDE_PATTERNS or path.suffix.lower() in EXCLUDE_SUFFIXES:
            continue
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        yield path


# ---------------------------------------------------------------------------
# registration (sealing)
# ---------------------------------------------------------------------------
def register_file(path, conn=None, with_md5=True, notes=None, progress=None):
    """Seal one file: compute its fingerprint and insert it into the registry.

    Already-registered files are left untouched -- a sealed fingerprint is
    immutable by design, so this never silently re-seals a modified file.
    Returns ``(row, created)``.
    """
    absolute, relative = _resolve(path)

    with db.cursor(conn) as cur:
        cur.execute(
            "SELECT * FROM evidence.evidence_files WHERE relative_path = %s",
            (relative,),
        )
        existing = cur.fetchone()
        if existing:
            return existing, False

    meta = file_metadata(absolute)
    sha256, md5, _ = hash_file(absolute, with_md5=with_md5, progress=progress)
    dataset, category = _classify(relative)

    with db.cursor(conn) as cur:
        cur.execute(
            """
            INSERT INTO evidence.evidence_files
                (relative_path, absolute_path, file_name, extension,
                 dataset, category, size_bytes, sha256, md5,
                 fs_modified_at, fs_created_at, registered_host, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (
                relative,
                str(absolute),
                absolute.name,
                absolute.suffix.lstrip(".").lower() or None,
                dataset,
                category,
                meta["size_bytes"],
                sha256,
                md5,
                meta["fs_modified_at"],
                meta["fs_created_at"],
                HOSTNAME,
                notes,
            ),
        )
        return cur.fetchone(), True


def register_all(root=None, with_md5=True, progress=None):
    """Seal every not-yet-registered evidence file. Returns a summary dict."""
    created, skipped = [], []
    with db.connection() as conn:
        for path in iter_evidence_files(root):
            row, was_new = register_file(
                path, conn=conn, with_md5=with_md5, progress=progress
            )
            (created if was_new else skipped).append(row["relative_path"])
    return {"registered": created, "already_sealed": skipped}


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------
def _get_record(relative, conn=None):
    with db.cursor(conn) as cur:
        cur.execute(
            "SELECT * FROM evidence.evidence_files WHERE relative_path = %s",
            (relative,),
        )
        row = cur.fetchone()
    if row is None:
        raise UnregisteredEvidenceError(
            "'{}' is not in the evidence registry. Seal it first by calling "
            "registry.register_all().".format(relative)
        )
    return row


def _log_check(record, status, computed_sha, observed_size, mode,
               duration_ms, purpose, case_ref, details=None, conn=None):
    """Append one entry to the chain-of-custody log."""
    with db.cursor(conn) as cur:
        cur.execute(
            """
            INSERT INTO evidence.integrity_checks
                (file_id, status, expected_sha256, computed_sha256,
                 expected_size, observed_size, check_mode, duration_ms,
                 purpose, case_ref, checked_host, details)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (
                record["id"], status, record["sha256"], computed_sha,
                record["size_bytes"], observed_size, mode, duration_ms,
                purpose, case_ref, HOSTNAME, details,
            ),
        )
        return cur.fetchone()


def verify_file(path, purpose=None, case_ref=None, mode="full",
                conn=None, progress=None, raise_on_failure=True):
    """Re-hash *path* and compare it against its sealed fingerprint.

    Every call -- pass or fail -- is written to ``evidence.integrity_checks``.
    On failure raises :class:`TamperedEvidenceError` unless
    ``raise_on_failure=False``, in which case the check row is returned.
    """
    absolute, relative = _resolve(path)
    record = _get_record(relative, conn=conn)
    started = time.time()

    if not absolute.exists():
        _log_check(record, "MISSING", None, None, mode, 0,
                   purpose, case_ref, "File not found on disk.", conn=conn)
        if raise_on_failure:
            raise MissingEvidenceError(relative, record["sha256"])
        return {"status": "MISSING", "relative_path": relative}

    observed_size = absolute.stat().st_size

    # Fast pre-check: a size change is already proof of modification, so there
    # is no point streaming 14 GB to confirm it.
    if observed_size != record["size_bytes"]:
        duration_ms = int((time.time() - started) * 1000)
        _log_check(record, "SIZE_MISMATCH", None, observed_size, "quick",
                   duration_ms, purpose, case_ref,
                   "Expected {} bytes, found {}.".format(
                       record["size_bytes"], observed_size), conn=conn)
        if raise_on_failure:
            raise TamperedEvidenceError(
                relative, record["sha256"], None, status="SIZE_MISMATCH"
            )
        return {"status": "SIZE_MISMATCH", "relative_path": relative}

    if mode == "quick":
        duration_ms = int((time.time() - started) * 1000)
        check = _log_check(record, "OK", None, observed_size, "quick",
                           duration_ms, purpose, case_ref,
                           "Size-only check; hash not recomputed.", conn=conn)
        return check

    computed_sha, _, _ = hash_file(absolute, progress=progress)
    duration_ms = int((time.time() - started) * 1000)
    status = "OK" if computed_sha == record["sha256"] else "TAMPERED"

    check = _log_check(record, status, computed_sha, observed_size, "full",
                       duration_ms, purpose, case_ref, conn=conn)

    if status != "OK" and raise_on_failure:
        raise TamperedEvidenceError(relative, record["sha256"], computed_sha)
    return check


def verify_all(root=None, mode="full", purpose="scheduled integrity sweep",
               case_ref=None, progress=None):
    """Verify every registered file without raising. Returns a summary dict."""
    results = {"OK": [], "TAMPERED": [], "SIZE_MISMATCH": [], "MISSING": [], "ERROR": []}
    with db.connection() as conn:
        with db.cursor(conn) as cur:
            cur.execute(
                "SELECT relative_path FROM evidence.evidence_files ORDER BY relative_path"
            )
            paths = [r["relative_path"] for r in cur.fetchall()]

        for relative in paths:
            try:
                check = verify_file(
                    relative, purpose=purpose, case_ref=case_ref, mode=mode,
                    conn=conn, progress=progress, raise_on_failure=False,
                )
                results[check["status"]].append(relative)
            except Exception as exc:  # I/O or permission failure
                results["ERROR"].append("{}: {}".format(relative, exc))
    return results


# ---------------------------------------------------------------------------
# guarded access -- the only sanctioned way to read evidence
# ---------------------------------------------------------------------------
def open_evidence(path, mode="rb", purpose=None, case_ref=None,
                  verify_mode="full", **open_kwargs):
    """Verify *path*, then open it read-only.

    Raises before any data is returned if the fingerprint does not match.
    """
    if "w" in mode or "a" in mode or "+" in mode:
        raise ValueError(
            "Evidence is read-only; refusing to open '{}' with mode '{}'.".format(path, mode)
        )

    absolute, _ = _resolve(path)
    verify_file(path, purpose=purpose, case_ref=case_ref, mode=verify_mode)
    return open(absolute, mode, **open_kwargs)


def read_csv(path, purpose=None, case_ref=None, verify_mode="full", **pandas_kwargs):
    """Verify an evidence CSV, then load it with pandas.

    Supports ``chunksize``/``nrows`` for the multi-GB files, e.g.::

        for chunk in read_csv("r4.2/http.csv", purpose="URL triage", chunksize=10**6):
            ...
    """
    import pandas as pd

    absolute, _ = _resolve(path)
    verify_file(path, purpose=purpose, case_ref=case_ref, mode=verify_mode)
    return pd.read_csv(absolute, **pandas_kwargs)
