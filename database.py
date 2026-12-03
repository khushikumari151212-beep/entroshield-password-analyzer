import sqlite3
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "database"
DB_PATH = DB_DIR / "entroshield.db"


def get_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_connection() -> sqlite3.Connection:
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """
    Initializes SQLite audit table.
    Plaintext passwords are never stored; only masked metadata and SHA-256 tags are saved.
    """
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_mask TEXT NOT NULL,
                length INTEGER NOT NULL,
                entropy_bits REAL NOT NULL,
                score INTEGER NOT NULL,
                strength_label TEXT NOT NULL,
                crack_time_estimate TEXT NOT NULL,
                findings TEXT NOT NULL,
                analyzed_at TEXT NOT NULL
            );
        """)
        conn.commit()


def save_analysis(record: dict) -> None:
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO analysis_history (
                password_mask, length, entropy_bits, score,
                strength_label, crack_time_estimate, findings, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            record["password_mask"],
            record["length"],
            record["entropy_bits"],
            record["score"],
            record["strength_label"],
            record["crack_time_estimate"],
            record["findings_text"],
            get_timestamp()
        ))
        conn.commit()


def fetch_history(limit: int = 200) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM analysis_history ORDER BY id DESC LIMIT ?;",
            (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def clear_history() -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM analysis_history;")
        conn.commit()
