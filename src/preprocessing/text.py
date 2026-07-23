"""Build the NLP corpus in investigation.extracted_text.

Streams email and file content, cleans it, and applies the keyword weak-label.
Every keyword-bearing (suspicious) document is a reservoir-sampled up to a cap,
and a balanced set of benign documents is sampled alongside -- so the corpus is
bounded in memory and roughly class-balanced, with the sampling reported rather
than silently truncated.
"""

import random
import re

import pandas as pd
import psycopg2.extras

from forensics import db as fdb
from forensics import read_csv

from . import aggregate, config

_NONPRINTABLE = re.compile(r"[^\x20-\x7e\s]")
_WS = re.compile(r"\s+")
_KEYWORDS = tuple(k.lower() for k in config.SUSPICIOUS_KEYWORDS)

TEXT_COLS = ["ts", "user_id", "source_type", "object", "content",
             "n_chars", "n_words", "matched_keywords", "weak_label",
             "evidence_file_id"]


def clean(text):
    """Normalise a raw content string: drop non-printables, collapse whitespace."""
    if not isinstance(text, str):
        return ""
    return _WS.sub(" ", _NONPRINTABLE.sub(" ", text)).strip()


def find_keywords(text_lower):
    return [k for k in _KEYWORDS if k in text_lower]


class _Reservoir:
    """Bounded uniform sample of a stream (classic reservoir sampling)."""

    def __init__(self, cap, rng):
        self.cap = cap
        self.rng = rng
        self.items = []
        self.seen = 0

    def offer(self, item):
        self.seen += 1
        if len(self.items) < self.cap:
            self.items.append(item)
        else:
            j = self.rng.randint(0, self.seen - 1)
            if j < self.cap:
                self.items[j] = item


def _evidence_id(rel):
    with fdb.cursor() as cur:
        cur.execute("SELECT id FROM evidence.evidence_files WHERE relative_path = %s", (rel,))
        row = cur.fetchone()
    return row["id"] if row else None


def _record(ts, user_id, source_type, obj, content, fid):
    cleaned = clean(content)
    matched = find_keywords(cleaned.lower())
    return (
        ts.to_pydatetime() if ts is not None and not pd.isna(ts) else None,
        user_id, source_type, obj, cleaned,
        len(cleaned), len(cleaned.split()),
        matched, "suspicious" if matched else "benign", fid,
    )


def build_corpus(sample_users=None, verify_mode="quick", max_stream_rows=None,
                 seed=42, progress=print):
    """Populate investigation.extracted_text from email + file content."""
    rng = random.Random(seed)
    susp = _Reservoir(config.CORPUS_SUSPICIOUS_CAP, rng)
    benign = _Reservoir(config.CORPUS_SUSPICIOUS_CAP * config.BENIGN_PER_SUSPICIOUS, rng)

    # ---- email ------------------------------------------------------------
    fid = _evidence_id(config.SOURCES["email"])
    scanned = 0
    reader = read_csv(config.SOURCES["email"], purpose="NLP corpus: email text",
                      verify_mode=verify_mode,
                      usecols=["date", "user", "to", "content"], chunksize=config.STREAM_ROWS)
    for chunk in reader:
        scanned += len(chunk)
        chunk = _filter(chunk, sample_users)
        chunk["dt"] = aggregate.parse_dt(chunk["date"])
        for r in chunk.itertuples(index=False):
            obj = (r.to[:60] if isinstance(r.to, str) else None)
            rec = _record(r.dt, r.user, "email", obj, r.content, fid)
            (susp if rec[8] == "suspicious" else benign).offer(rec)
        if max_stream_rows and scanned >= max_stream_rows:
            break
    progress("  email scanned: {:,}".format(scanned))

    # ---- file -------------------------------------------------------------
    fid = _evidence_id(config.SOURCES["file"])
    df = _filter(read_csv(config.SOURCES["file"], purpose="NLP corpus: file text",
                          verify_mode=verify_mode,
                          usecols=["date", "user", "filename", "content"]), sample_users)
    df["dt"] = aggregate.parse_dt(df["date"])
    for r in df.itertuples(index=False):
        rec = _record(r.dt, r.user, "file", r.filename, r.content, fid)
        (susp if rec[8] == "suspicious" else benign).offer(rec)
    progress("  file scanned: {:,}".format(len(df)))

    # ---- balance benign to the ratio and load -----------------------------
    keep_benign = min(len(benign.items), len(susp.items) * config.BENIGN_PER_SUSPICIOUS)
    benign_kept = rng.sample(benign.items, keep_benign) if keep_benign else []
    rows = susp.items + benign_kept

    with fdb.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE investigation.extracted_text")
            psycopg2.extras.execute_values(cur,
                "INSERT INTO investigation.extracted_text ({}) VALUES %s".format(
                    ", ".join(TEXT_COLS)),
                rows, page_size=5_000)

    summary = {
        "suspicious_kept": len(susp.items),
        "suspicious_seen": susp.seen,
        "benign_kept": len(benign_kept),
        "benign_seen": benign.seen,
        "total_rows": len(rows),
    }
    progress("suspicious: {:,} kept of {:,} seen".format(susp.items.__len__(), susp.seen))
    progress("benign:     {:,} kept of {:,} seen".format(len(benign_kept), benign.seen))
    return summary


def _filter(df, users):
    return df if users is None else df[df["user"].isin(users)]
