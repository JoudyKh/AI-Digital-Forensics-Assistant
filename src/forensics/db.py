"""Thin PostgreSQL access layer for the evidence registry."""

from contextlib import contextmanager

import psycopg2
import psycopg2.extras

from .config import SQL_DIR, db_params


@contextmanager
def connection():
    """Transactional connection: commits on success, rolls back on error."""
    conn = psycopg2.connect(**db_params())
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def cursor(conn=None):
    """Dict-returning cursor. Opens its own connection when *conn* is None."""
    if conn is not None:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            yield cur
        return

    with connection() as own:
        with own.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            yield cur


def apply_schema(sql_file="01_evidence_registry.sql"):
    """Execute the schema DDL. Idempotent -- safe to re-run."""
    path = SQL_DIR / sql_file
    sql = path.read_text(encoding="utf-8")
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
    return path
