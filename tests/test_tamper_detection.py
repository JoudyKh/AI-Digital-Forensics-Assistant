"""Self-test for the evidence integrity layer.

Runs entirely against a throwaway directory in the system temp folder -- the
real evidence under data/ is never opened, moved, or modified by this test.
Rows created in the registry are unsealed and removed at the end.

    python tests/test_tamper_detection.py
"""
# =============================================================================
# ملخص -- كيف بيشتغل هاد الملف
# -----------------------------------------------------------------------------
# اختبار ذاتي شامل لطبقة كشف التلاعب، بيشتغل كامل على مجلد مؤقت (sandbox) --
# الملفات الحقيقية تحت data/ ما بتنلمس أبداً، وصفوف الاختبار بتنمسح من
# قاعدة البيانات بالنهاية (بعد فك الختم والحراسة مؤقتاً بشكل متعمد وصريح).
#
# السيناريوهات المغطاة:
#   - ملف سليم              -> لازم يرجع OK
#   - تعديل بنفس عدد البايتات -> لازم يُكتشف بالهاش فقط (فحص الحجم ما بيكفي)
#   - تعديل يغيّر الحجم       -> لازم يُكتشف بفحص الحجم السريع (بدون هاش كامل)
#   - ملف محذوف              -> لازم يرجع MISSING
#   - open_evidence           -> يرفض قراءة ملف متلاعب، ويرفض وضع الكتابة
#   - سجل الحراسة            -> كل حادثة (TAMPERED/SIZE_MISMATCH/MISSING)
#                              لازم تكون مسجلة فعلياً
#   - append-only            -> UPDATE و DELETE المباشرين على integrity_checks
#                              لازم يفشلوا فعلياً على مستوى قاعدة البيانات
#
# الهدف: التأكد إن كل ضمانات التصميم (الهاش، الحراس، الـ append-only) شغالة
# فعلياً بالتطبيق العملي، مش بس موجودة نظرياً بالكود.
# =============================================================================
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from forensics import db, registry  # noqa: E402
from forensics.errors import TamperedEvidenceError  # noqa: E402

PASSED, FAILED = [], []


def check(name, condition, detail=""):
    (PASSED if condition else FAILED).append(name)
    print("  {}  {}{}".format("PASS" if condition else "FAIL", name,
                              "  -- " + detail if detail else ""))


def cleanup(relative_paths):
    """Remove the sandbox rows this test created.

    Both guards have to be lifted to do it, which is the point: purging registry
    history requires table-owner privileges and an explicit, deliberate override.
    Nothing here touches rows belonging to real evidence.
    """
    if not relative_paths:
        return
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("ALTER TABLE evidence.integrity_checks "
                        "DISABLE TRIGGER trg_forbid_log_mutation")
            try:
                cur.execute(
                    "DELETE FROM evidence.integrity_checks WHERE file_id IN "
                    "(SELECT id FROM evidence.evidence_files "
                    "  WHERE relative_path = ANY(%s))", (relative_paths,))
                cur.execute("UPDATE evidence.evidence_files SET is_sealed = FALSE "
                            "WHERE relative_path = ANY(%s)", (relative_paths,))
                cur.execute("DELETE FROM evidence.evidence_files "
                            "WHERE relative_path = ANY(%s)", (relative_paths,))
            finally:
                cur.execute("ALTER TABLE evidence.integrity_checks "
                            "ENABLE TRIGGER trg_forbid_log_mutation")


def main():
    sandbox = Path(tempfile.mkdtemp(prefix="evidence_selftest_"))
    original_root = registry.DATA_ROOT
    registry.DATA_ROOT = sandbox          # keep the real data/ untouched

    intact = sandbox / "intact.csv"
    tampered = sandbox / "tampered.csv"
    resized = sandbox / "resized.csv"
    vanished = sandbox / "vanished.csv"
    for f in (intact, tampered, resized, vanished):
        f.write_text("user,activity\nAAM0658,logon\n", encoding="utf-8")

    names = [f.name for f in (intact, tampered, resized, vanished)]
    created = []
    try:
        # Sandbox paths are relative to the sandbox root, so a previous aborted
        # run can leave colliding rows behind. Clear them before sealing.
        cleanup(names)

        print("\nSealing sandbox files...")
        for f in (intact, tampered, resized, vanished):
            row, was_new = registry.register_file(f)
            created.append(row["relative_path"])
            check("sealed {}".format(f.name), was_new and len(row["sha256"]) == 64)

        print("\nUnmodified file must verify clean:")
        result = registry.verify_file(intact, purpose="self-test")
        check("intact -> OK", result["status"] == "OK")

        print("\nSame-size content change must be caught by the hash:")
        # Identical byte count -> only the hash can reveal this edit.
        tampered.write_text("user,activity\nZZZ9999,logon\n", encoding="utf-8")
        check("tamper keeps file size identical",
              tampered.stat().st_size == intact.stat().st_size)
        try:
            registry.verify_file(tampered, purpose="self-test")
            check("tampered -> raises", False, "no exception raised")
        except TamperedEvidenceError as exc:
            check("tampered -> raises TamperedEvidenceError", exc.status == "TAMPERED")

        print("\nSize change must be caught without a full re-hash:")
        resized.write_text("user,activity\nAAM0658,logon\nEXTRA,row\n", encoding="utf-8")
        try:
            registry.verify_file(resized, purpose="self-test")
            check("resized -> raises", False, "no exception raised")
        except TamperedEvidenceError as exc:
            check("resized -> SIZE_MISMATCH", exc.status == "SIZE_MISMATCH")

        print("\nDeleted evidence must be reported as MISSING:")
        vanished.unlink()
        try:
            registry.verify_file(vanished, purpose="self-test")
            check("missing -> raises", False, "no exception raised")
        except TamperedEvidenceError as exc:
            check("missing -> MISSING", exc.status == "MISSING")

        print("\nReads of altered evidence must be refused:")
        try:
            registry.open_evidence(tampered, purpose="self-test")
            check("open_evidence blocks tampered file", False, "file was opened")
        except TamperedEvidenceError:
            check("open_evidence blocks tampered file", True)

        try:
            registry.open_evidence(intact, mode="wb", purpose="self-test")
            check("write mode rejected", False, "write handle granted")
        except ValueError:
            check("write mode rejected", True)

        print("\nEvery check must be recorded in the custody log:")
        with db.cursor() as cur:
            cur.execute(
                """
                SELECT c.status, f.relative_path
                  FROM evidence.integrity_checks c
                  JOIN evidence.evidence_files f ON f.id = c.file_id
                 WHERE f.relative_path = ANY(%s)
                """, (created,))
            logged = [r["status"] for r in cur.fetchall()]
        check("custody log has TAMPERED entry", "TAMPERED" in logged)
        check("custody log has SIZE_MISMATCH entry", "SIZE_MISMATCH" in logged)
        check("custody log has MISSING entry", "MISSING" in logged)

        print("\nAppend-only guarantee on the custody log:")
        for operation, sql in (
            ("UPDATE", "UPDATE evidence.integrity_checks SET status = 'OK' "
                       "WHERE file_id IN (SELECT id FROM evidence.evidence_files "
                       "                   WHERE relative_path = ANY(%s))"),
            ("DELETE", "DELETE FROM evidence.integrity_checks "
                       "WHERE file_id IN (SELECT id FROM evidence.evidence_files "
                       "                   WHERE relative_path = ANY(%s))"),
        ):
            try:
                with db.connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(sql, (created,))
                check("custody log rejects {}".format(operation), False,
                      "{} succeeded".format(operation.lower()))
            except Exception:
                check("custody log rejects {}".format(operation), True)

    finally:
        cleanup(created)
        registry.DATA_ROOT = original_root
        shutil.rmtree(sandbox, ignore_errors=True)

    print("\n{} passed, {} failed".format(len(PASSED), len(FAILED)))
    for name in FAILED:
        print("  FAILED: {}".format(name))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
