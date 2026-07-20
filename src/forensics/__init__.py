"""Digital Forensics Assistant -- evidence integrity layer.

The dataset under ``data/`` is evidence: read-only, never modified.
Every read goes through :func:`open_evidence`, which re-hashes the file and
refuses to hand it over if the fingerprint no longer matches the sealed record.
"""

from .errors import EvidenceError, TamperedEvidenceError, UnregisteredEvidenceError
from .registry import (
    open_evidence,
    read_csv,
    register_all,
    register_file,
    verify_all,
    verify_file,
)

__all__ = [
    "EvidenceError",
    "TamperedEvidenceError",
    "UnregisteredEvidenceError",
    "open_evidence",
    "read_csv",
    "register_all",
    "register_file",
    "verify_all",
    "verify_file",
]
