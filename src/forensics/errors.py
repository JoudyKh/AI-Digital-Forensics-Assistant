"""Exceptions raised by the evidence integrity layer."""


class EvidenceError(Exception):
    """Base class for every evidence-integrity failure."""


class UnregisteredEvidenceError(EvidenceError):
    """The file has no sealed fingerprint in the registry, so it cannot be trusted."""


class TamperedEvidenceError(EvidenceError):
    """The file on disk no longer matches its sealed fingerprint.

    Raised instead of returning data: a modified evidence file is inadmissible,
    and the incident has already been written to ``evidence.integrity_checks``.
    """

    def __init__(self, relative_path, expected, computed, status="TAMPERED"):
        self.relative_path = relative_path
        self.expected = expected
        self.computed = computed
        self.status = status
        super().__init__(
            "INTEGRITY FAILURE [{status}] on '{path}'\n"
            "  expected sha256: {expected}\n"
            "  computed sha256: {computed}\n"
            "  The file has been altered since it was sealed and will not be read.".format(
                status=status, path=relative_path, expected=expected, computed=computed
            )
        )


class MissingEvidenceError(TamperedEvidenceError):
    """The registered file is no longer present on disk."""

    def __init__(self, relative_path, expected):
        super().__init__(relative_path, expected, None, status="MISSING")
