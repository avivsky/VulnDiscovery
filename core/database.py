import os
import json
import time
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "data", "vulndiscovery.db")

_DB_LOCK = threading.Lock()

DEFAULT_SETTINGS: Dict[str, str] = {
    "nvd_api_key": "",
    "offline_mode": "false",
    "cache_ttl_days": "7",
}


def get_conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _get_table_columns(cursor: sqlite3.Cursor, table_name: str) -> set:
    cursor.execute(f"PRAGMA table_info({table_name})")
    return {row["name"] for row in cursor.fetchall()}


def init_db() -> None:
    """Initializes SQLite tables and migrates any legacy schema safely."""
    with _DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.cursor()

            # 1. Application Settings Table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_settings_key
                ON settings(key)
            """)
            for k, v in DEFAULT_SETTINGS.items():
                cur.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, v)
                )

            # 2. NVD CVE Cache Table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS cve_cache (
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    cves_json TEXT NOT NULL,
                    source TEXT DEFAULT 'nvd_live',
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (vendor, product)
                )
            """)

            cache_cols = _get_table_columns(cur, "cve_cache")
            if "source" not in cache_cols:
                cur.execute("ALTER TABLE cve_cache ADD COLUMN source TEXT DEFAULT 'nvd_live'")
            if "updated_at" not in cache_cols:
                cur.execute("ALTER TABLE cve_cache ADD COLUMN updated_at REAL DEFAULT 0")

            # Deduplicate legacy rows and guarantee UNIQUE constraint for ON CONFLICT(vendor, product)
            cur.execute("""
                DELETE FROM cve_cache
                WHERE rowid NOT IN (
                    SELECT MAX(rowid)
                    FROM cve_cache
                    GROUP BY LOWER(vendor), LOWER(product)
                )
            """)
            cur.execute("""
                UPDATE cve_cache
                SET vendor = LOWER(TRIM(vendor)),
                    product = LOWER(TRIM(product))
            """)
            cur.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_cve_cache_vendor_product
                ON cve_cache(vendor, product)
            """)

            # 3. Scan History Table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    total_pages INTEGER DEFAULT 0,
                    files_scanned INTEGER DEFAULT 0,
                    elapsed_seconds REAL DEFAULT 0.0,
                    min_severity TEXT DEFAULT 'MEDIUM',
                    completed_at TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    inventory_json TEXT DEFAULT '[]',
                    created_at REAL NOT NULL
                )
            """)

            hist_cols = _get_table_columns(cur, "scan_history")
            if "files_scanned" not in hist_cols:
                cur.execute("ALTER TABLE scan_history ADD COLUMN files_scanned INTEGER DEFAULT 0")
            if "elapsed_seconds" not in hist_cols:
                cur.execute("ALTER TABLE scan_history ADD COLUMN elapsed_seconds REAL DEFAULT 0.0")
            if "min_severity" not in hist_cols:
                cur.execute("ALTER TABLE scan_history ADD COLUMN min_severity TEXT DEFAULT 'MEDIUM'")
            if "inventory_json" not in hist_cols:
                cur.execute("ALTER TABLE scan_history ADD COLUMN inventory_json TEXT DEFAULT '[]'")
            if "created_at" not in hist_cols:
                cur.execute("ALTER TABLE scan_history ADD COLUMN created_at REAL DEFAULT 0")

            cur.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_history_id
                ON scan_history(id)
            """)

            conn.commit()
        finally:
            conn.close()


def get_settings() -> Dict[str, str]:
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM settings")
        result = dict(DEFAULT_SETTINGS)
        for row in cur.fetchall():
            result[row["key"]] = row["value"]
        return result
    finally:
        conn.close()


def update_settings(updates: Dict[str, Any]) -> Dict[str, str]:
    with _DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.cursor()
            for k, v in updates.items():
                if v is None:
                    continue
                cur.execute(
                    """
                    INSERT INTO settings (key, value)
                    VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (str(k), str(v).strip())
                )
            conn.commit()
        finally:
            conn.close()
    return get_settings()


def _parse_timestamp(raw_ts: Any) -> Optional[float]:
    if raw_ts is None:
        return None
    if isinstance(raw_ts, (int, float)):
        return float(raw_ts)
    if isinstance(raw_ts, str):
        try:
            return float(raw_ts)
        except ValueError:
            try:
                return datetime.fromisoformat(raw_ts).timestamp()
            except ValueError:
                return None
    return None


def get_cached_cves(
    vendor: str,
    product: str,
    ttl_days: int = 7
) -> Optional[List[Dict[str, Any]]]:
    clean_vend = (vendor or "").strip().lower()
    clean_prod = (product or "").strip().lower()
    if not clean_vend or not clean_prod:
        return None

    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT cves_json, updated_at
            FROM cve_cache
            WHERE vendor = ? AND product = ?
            """,
            (clean_vend, clean_prod)
        )
        row = cur.fetchone()
        if not row:
            return None

        ts = _parse_timestamp(row["updated_at"])
        if ts is None or (time.time() - ts) > (max(1, ttl_days) * 86400):
            return None

        try:
            parsed = json.loads(row["cves_json"])
            return parsed if isinstance(parsed, list) else None
        except (TypeError, json.JSONDecodeError):
            return None
    finally:
        conn.close()


def set_cached_cves(
    vendor: str,
    product: str,
    cves: List[Dict[str, Any]],
    source: str = "nvd_live"
) -> None:
    clean_vend = (vendor or "").strip().lower()
    clean_prod = (product or "").strip().lower()
    if not clean_vend or not clean_prod:
        return

    payload_json = json.dumps(cves or [], ensure_ascii=False)
    now_ts = time.time()

    with _DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO cve_cache (vendor, product, cves_json, source, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(vendor, product) DO UPDATE SET
                    cves_json = excluded.cves_json,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (clean_vend, clean_prod, payload_json, source, now_ts)
            )
            conn.commit()
        finally:
            conn.close()


def clear_cve_cache() -> None:
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM cve_cache")
            conn.commit()
        finally:
            conn.close()


def save_scan_record(record: Dict[str, Any]) -> None:
    scan_id = str(record["id"])
    filename = str(record.get("filename", "Unknown.pdf"))
    total_pages = int(record.get("total_pages", 0) or 0)
    files_scanned = int(record.get("files_scanned", 0) or 0)
    elapsed_seconds = float(record.get("elapsed_seconds", 0.0) or 0.0)
    min_severity = str(record.get("min_severity", "MEDIUM")).upper()
    completed_at = str(record.get("completed_at") or datetime.now().strftime("%d/%m/%Y, %H:%M"))

    summary_json = json.dumps(record.get("summary") or {}, ensure_ascii=False)
    results_json = json.dumps(record.get("results") or [], ensure_ascii=False)
    inventory_json = json.dumps(record.get("inventory") or [], ensure_ascii=False)
    now_ts = time.time()

    with _DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO scan_history (
                    id, filename, total_pages, files_scanned, elapsed_seconds,
                    min_severity, completed_at, summary_json, results_json,
                    inventory_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    filename = excluded.filename,
                    total_pages = excluded.total_pages,
                    files_scanned = excluded.files_scanned,
                    elapsed_seconds = excluded.elapsed_seconds,
                    min_severity = excluded.min_severity,
                    completed_at = excluded.completed_at,
                    summary_json = excluded.summary_json,
                    results_json = excluded.results_json,
                    inventory_json = excluded.inventory_json
                """,
                (
                    scan_id,
                    filename,
                    total_pages,
                    files_scanned,
                    elapsed_seconds,
                    min_severity,
                    completed_at,
                    summary_json,
                    results_json,
                    inventory_json,
                    now_ts,
                )
            )
            conn.commit()
        finally:
            conn.close()


def list_scan_history(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, filename, total_pages, files_scanned, elapsed_seconds,
                   min_severity, completed_at, summary_json
            FROM scan_history
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            (limit,)
        )
        history: List[Dict[str, Any]] = []
        for row in cur.fetchall():
            try:
                summary = json.loads(row["summary_json"]) if row["summary_json"] else {}
            except (TypeError, json.JSONDecodeError):
                summary = {}

            history.append({
                "id": row["id"],
                "filename": row["filename"],
                "total_pages": row["total_pages"],
                "files_scanned": row["files_scanned"],
                "elapsed_seconds": row["elapsed_seconds"],
                "min_severity": row["min_severity"],
                "completed_at": row["completed_at"],
                "summary": summary,
            })
        return history
    finally:
        conn.close()


def get_scan_record(scan_id: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,))
        row = cur.fetchone()
        if not row:
            return None

        try:
            summary = json.loads(row["summary_json"]) if row["summary_json"] else {}
        except (TypeError, json.JSONDecodeError):
            summary = {}

        try:
            results = json.loads(row["results_json"]) if row["results_json"] else []
        except (TypeError, json.JSONDecodeError):
            results = []

        try:
            inventory = json.loads(row["inventory_json"]) if row["inventory_json"] else []
        except (TypeError, json.JSONDecodeError):
            inventory = []

        return {
            "id": row["id"],
            "filename": row["filename"],
            "total_pages": row["total_pages"],
            "files_scanned": row["files_scanned"],
            "elapsed_seconds": row["elapsed_seconds"],
            "min_severity": row["min_severity"],
            "completed_at": row["completed_at"],
            "summary": summary,
            "results": results,
            "inventory": inventory,
        }
    finally:
        conn.close()


def delete_scan_record(scan_id: str) -> bool:
    with _DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()