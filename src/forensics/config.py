"""Paths and database settings.

Credentials are read from the ``.env`` file at the project root (never hardcoded
and never committed -- see ``.gitignore``).
"""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - dotenv is optional
    load_dotenv = None

# src/forensics/config.py -> src/forensics -> src -> project root
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_ROOT = PROJECT_ROOT / "data"
SQL_DIR = PROJECT_ROOT / "sql"

if load_dotenv is not None:
    load_dotenv(PROJECT_ROOT / ".env")


def db_params():
    """Connection parameters for ``psycopg2.connect``."""
    return {
        "host": os.getenv("PGHOST", "127.0.0.1"),
        "port": int(os.getenv("PGPORT", "5432")),
        "dbname": os.getenv("PGDATABASE", "forensics_db"),
        "user": os.getenv("PGUSER", "postgres"),
        "password": os.getenv("PGPASSWORD", ""),
    }


# Files that are not evidence and should not be registered.
EXCLUDE_PATTERNS = (".gitignore", ".dvc", ".dvcignore")

# Working artefacts that live under data/ but are code, not evidence.
# Registering them would raise false TAMPERED alarms every time they change.
EXCLUDE_SUFFIXES = (".dvc", ".ipynb", ".pyc")

# Read size used while hashing. 8 MiB keeps the 14 GB http.csv streaming fast
# without ever loading a whole file into memory.
HASH_CHUNK_SIZE = 8 * 1024 * 1024
