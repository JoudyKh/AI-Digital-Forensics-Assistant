"""Tunable constants for feature extraction.

Everything a human might reasonably want to adjust -- what counts as
"after hours", which domains are job sites, how file extensions map to
categories -- lives here, so the aggregation code stays declarative.
"""

# The organisation's own email/web domain. Anything else is "external".
COMPANY_DOMAIN = "dtaa.com"

# Working hours. Activity strictly before START or at/after END, or on a
# weekend, is flagged as after-hours -- a core insider-threat signal.
WORK_START_HOUR = 8
WORK_END_HOUR = 18   # 6 PM

# --- URL categories -----------------------------------------------------------
# Matched as substrings against the lower-cased domain. Grounded in the five
# red-team scenarios (data exfiltration to leak/cloud sites, job hunting).
JOB_SEARCH_DOMAINS = (
    "linkedin.com", "monster.com", "careerbuilder.com", "indeed.com",
    "simplyhired.com", "jobhunt.org", "job-hunt.org", "dice.com", "glassdoor.com",
)
CLOUD_STORAGE_DOMAINS = (
    "dropbox.com", "drive.google.com", "docs.google.com", "box.com",
    "onedrive.live.com", "mediafire.com", "megaupload.com", "4shared.com",
)
LEAK_DOMAINS = (
    "wikileaks.org", "pastebin.com",
)

# --- NLP weak-labelling keywords ---------------------------------------------
# CERT text is synthetic; the real "suspicious" signal is the presence of these
# planted terms (the report's keyword-based bootstrap when no text labels exist).
# Matched case-insensitively as whole-ish words against email/file content.
SUSPICIOUS_KEYWORDS = (
    "confidential", "password", "transfer", "transfert", "secret", "classified",
    "wikileaks", "dropbox", "keylogger", "resume", "layoff", "steal", "leak",
    "proprietary", "insider", "espionage", "sabotage", "salary_list", "salary list",
)

# How many benign documents to keep per suspicious one, for a balanced corpus.
BENIGN_PER_SUSPICIOUS = 4

# Upper bound on kept suspicious docs (benign cap = this * BENIGN_PER_SUSPICIOUS).
# Reservoir-sampled, so memory stays bounded on the multi-GB email stream.
CORPUS_SUSPICIOUS_CAP = 40_000

# --- file extension buckets ---------------------------------------------------
DOC_EXTENSIONS = (".doc", ".docx", ".pdf", ".txt", ".xls", ".xlsx", ".ppt", ".pptx", ".csv")
EXE_EXTENSIONS = (".exe", ".dll", ".bat", ".sh", ".msi", ".scr")
ARCHIVE_EXTENSIONS = (".zip", ".rar", ".7z", ".tar", ".gz")

# --- evidence file locations (relative to data/) ------------------------------
SOURCES = {
    "logon":  "r4.2/logon.csv",
    "device": "r4.2/device.csv",
    "http":   "r4.2/http.csv",
    "email":  "r4.2/email.csv",
    "file":   "r4.2/file.csv",
}
PSYCHOMETRIC = "r4.2/psychometric.csv"
LDAP_DIR = "r4.2/LDAP"
INSIDERS = "answers/insiders.csv"

# Chunk size (rows) for streaming the multi-GB sources (http, email).
STREAM_ROWS = 500_000
