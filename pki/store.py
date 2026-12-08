"""SQLite certificate inventory.

OpenSSL's index.txt stays the source of truth for revocation. This table adds
the metadata an operator wants to query: profile, SANs, algorithm, expiry and
which certificate replaced which.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS certs (
    serial            TEXT PRIMARY KEY,
    family            TEXT NOT NULL,
    profile           TEXT NOT NULL,
    subject           TEXT NOT NULL,
    sans              TEXT NOT NULL,
    public_key_alg    TEXT NOT NULL,
    signature_alg     TEXT NOT NULL,
    not_before        TEXT NOT NULL,
    not_after         TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'valid',
    revoked_at        TEXT,
    revocation_reason TEXT,
    replaced_by       TEXT,
    csr_pem           TEXT NOT NULL,
    cert_pem          TEXT NOT NULL
);
"""

PUBLIC_COLUMNS = (
    "serial", "family", "profile", "subject", "sans", "public_key_alg", "signature_alg",
    "not_before", "not_after", "status", "revoked_at", "revocation_reason", "replaced_by",
)


class CertStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def add(self, *, family: str, profile: str, sans: list[str], csr_pem: str, cert_pem: str, info: dict) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO certs (serial, family, profile, subject, sans, public_key_alg, signature_alg,"
                " not_before, not_after, csr_pem, cert_pem) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    info["serial"], family, profile, info["subject"], json.dumps(sans),
                    info["public_key_algorithm"], info["signature_algorithm"],
                    info["not_before"].isoformat(), info["not_after"].isoformat(), csr_pem, cert_pem,
                ),
            )

    def get(self, serial: str, *, include_pem: bool = False) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM certs WHERE serial = ?", (serial.upper(),)).fetchone()
        return self._row(row, include_pem) if row else None

    def list(self, family: str | None = None, status: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM certs WHERE 1=1", []
        if family:
            sql += " AND family = ?"
            args.append(family)
        if status:
            sql += " AND status = ?"
            args.append(status)
        with self._lock:
            rows = self._conn.execute(sql + " ORDER BY not_before DESC", args).fetchall()
        return [self._row(r, False) for r in rows]

    def mark_revoked(self, serial: str, reason: str, status: str = "revoked", replaced_by: str | None = None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE certs SET status = ?, revoked_at = ?, revocation_reason = ?, replaced_by = ? WHERE serial = ?",
                (status, datetime.now(timezone.utc).isoformat(), reason, replaced_by, serial.upper()),
            )

    @staticmethod
    def _row(row: sqlite3.Row, include_pem: bool) -> dict:
        d = {k: row[k] for k in PUBLIC_COLUMNS}
        d["sans"] = json.loads(d["sans"])
        if include_pem:
            d["cert_pem"] = row["cert_pem"]
            d["csr_pem"] = row["csr_pem"]
        return d
