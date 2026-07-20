"""Streaming file hashing.

Evidence files reach 14 GB, so hashes are always computed chunk-by-chunk;
nothing is ever read fully into memory and files are opened read-only.
"""
# =============================================================================
# ملخص -- كيف بيشتغل هاد الملف
# -----------------------------------------------------------------------------
# ١. hash_file
#    بتحسب SHA-256 (و MD5 اختياري) لملف عن طريق قراءته على أجزاء صغيرة
#    (chunks) بدل تحميله كامل بالذاكرة -- ضروري لأنه بعض الملفات توصل
#    لـ 14 GB. الملف بينفتح read-only دايماً. فيها معامل progress اختياري
#    لعرض شريط تقدم أثناء الهش على الملفات الكبيرة.
#
# ٢. file_metadata
#    بتجمع بيانات نظام الملفات وقت التسجيل: الحجم، وقت آخر تعديل، ووقت
#    الإنشاء (كلها UTC) -- بتنخزن جنب البصمة كمرجع إضافي بس مش كبديل
#    عنها.
#
# ٣. human_size
#    دالة تنسيق بس: بتحول عدد البايتات لصيغة مقروءة (KB/MB/GB/TB) لعرضها
#    بالنوتبوك.
#
# الخلاصة: هاد الملف هو الطبقة الوحيدة المسؤولة عن حساب البصمات، وبيضمن
# إنه حتى الملفات الضخمة تنهش بأمان وكفاءة بدون ما تستهلك الذاكرة كاملة.
# =============================================================================
import hashlib
import os
from datetime import datetime, timezone

from .config import HASH_CHUNK_SIZE


def hash_file(path, with_md5=False, chunk_size=HASH_CHUNK_SIZE, progress=None):
    """Return ``(sha256_hex, md5_hex_or_None, size_bytes)`` for *path*.

    ``progress`` is an optional callable receiving the number of bytes read so
    far -- useful for showing a progress line on the multi-GB files.
    """
    sha = hashlib.sha256()
    md5 = hashlib.md5() if with_md5 else None
    size = 0

    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            sha.update(chunk)
            if md5 is not None:
                md5.update(chunk)
            size += len(chunk)
            if progress is not None:
                progress(size)

    return sha.hexdigest(), (md5.hexdigest() if md5 else None), size


def file_metadata(path):
    """Filesystem metadata captured alongside the fingerprint."""
    st = os.stat(path)
    return {
        "size_bytes": st.st_size,
        "fs_modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
        "fs_created_at": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc),
    }


def human_size(num_bytes):
    """Format a byte count for display."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return "{:.1f} {}".format(value, unit)
        value /= 1024.0
