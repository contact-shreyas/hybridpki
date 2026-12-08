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
CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    kind    TEXT NOT NULL,
    serial  TEXT,
    family  TEXT,
    detail  TEXT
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

    # ----- audit trail ----------------------------------------------------------
    def log_event(self, kind: str, *, serial: str | None = None, family: str | None = None, detail: str = "") -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO events (at, kind, serial, family, detail) VALUES (?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), kind, serial, family, detail),
            )

    def events(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ----- dashboard statistics ---------------------------------------------------
    def stats(self, expiring_days: int = 30) -> dict:
        now = datetime.now(timezone.utc)
        with self._lock:
            rows = self._conn.execute("SELECT family, profile, status, public_key_alg, not_after FROM certs").fetchall()
        by_status: dict[str, int] = {"valid": 0, "revoked": 0, "superseded": 0}
        by_family: dict[str, dict[str, int]] = {}
        by_algorithm: dict[str, int] = {}
        by_profile: dict[str, int] = {}
        expiring, expired = 0, 0
        for r in rows:
            by_status[r["status"]] = by_status.get(r["status"], 0) + 1
            fam = by_family.setdefault(r["family"], {"valid": 0, "revoked": 0, "superseded": 0})
            fam[r["status"]] = fam.get(r["status"], 0) + 1
            by_algorithm[r["public_key_alg"]] = by_algorithm.get(r["public_key_alg"], 0) + 1
            by_profile[r["profile"]] = by_profile.get(r["profile"], 0) + 1
            if r["status"] == "valid":
                left = (datetime.fromisoformat(r["not_after"]) - now).days
                if left < 0:
                    expired += 1
                elif left <= expiring_days:
                    expiring += 1
        valid_pqc = by_family.get("pqc", {}).get("valid", 0)
        return {
            "total": len(rows),
            "by_status": by_status,
            "by_family": by_family,
            "by_algorithm": by_algorithm,
            "by_profile": by_profile,
            "expiring_soon": expiring,
            "expired": expired,
            "expiring_window_days": expiring_days,
            "pqc_share_of_valid": round(100 * valid_pqc / by_status["valid"]) if by_status["valid"] else None,
        }

    @staticmethod
    def _row(row: sqlite3.Row, include_pem: bool) -> dict:
        d = {k: row[k] for k in PUBLIC_COLUMNS}
        d["sans"] = json.loads(d["sans"])
        if include_pem:
            d["cert_pem"] = row["cert_pem"]
            d["csr_pem"] = row["csr_pem"]
        return d
