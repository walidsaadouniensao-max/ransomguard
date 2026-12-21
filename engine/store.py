"""Owner: C. SQLite storage for the engine.

Tables: host_features, net_features, scores, alerts, actions, timeline, allowlist, host_seen.
One connection guarded by a lock (FastAPI runs sync routes in a thread pool).
The connection opens lazily, so importing this module never creates a file.
Use db_path=":memory:" in tests.
"""
import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from common.schemas import (
    Action, ActionResult, Alert, AlertStatus, HostFeatures, NetFeatures, TimelineEvent,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_features(
    host_id TEXT, window_start REAL, data TEXT,
    PRIMARY KEY (host_id, window_start));
CREATE TABLE IF NOT EXISTS net_features(
    host_ip TEXT, window_start REAL, host_id TEXT, data TEXT,
    PRIMARY KEY (host_ip, window_start));
CREATE TABLE IF NOT EXISTS scores(
    host_id TEXT, window_start REAL, risk REAL, level TEXT,
    host_rule REAL, net_rule REAL, ml REAL,
    PRIMARY KEY (host_id, window_start));
CREATE TABLE IF NOT EXISTS alerts(
    alert_id TEXT PRIMARY KEY, host_id TEXT, first_window REAL, last_window REAL,
    seen_window REAL, calm_windows INTEGER DEFAULT 0, status TEXT, data TEXT,
    created_at REAL);
CREATE TABLE IF NOT EXISTS actions(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, action_id TEXT UNIQUE, alert_id TEXT,
    host_id TEXT, type TEXT, status TEXT, ok INTEGER, delivered_at REAL,
    data TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS timeline(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, host_id TEXT, alert_id TEXT,
    kind TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS allowlist(key TEXT PRIMARY KEY, added_at REAL);
CREATE TABLE IF NOT EXISTS host_seen(
    host_id TEXT PRIMARY KEY, last_window REAL, last_received REAL);
"""

# action status: pending (queued) -> delivered (sent to the agent) -> done (ok) | failed (not ok);
# cancelled = removed before it was ever sent.


class Store:
    def __init__(self, db_path: str = "engine/ransomguard.db") -> None:
        self.db_path = db_path
        self.lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            if self.db_path != ":memory:":
                Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(SCHEMA)
        return self._conn

    def init(self) -> None:
        _ = self.conn

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            try:
                cur = self.conn.execute(sql, args)
                self.conn.commit()
                return cur
            except Exception:
                self.conn.rollback()
                raise

    def _all(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    # ---------- features ----------
    def put_host_features(self, hf: HostFeatures, received_at: Optional[float] = None) -> None:
        self._exec("INSERT OR REPLACE INTO host_features VALUES (?,?,?)",
                   (hf.host_id, hf.window_start, hf.model_dump_json()))
        if received_at is not None:
            # engine-clock time of the last window: liveness that does not depend on the agent's clock
            self._exec("""INSERT INTO host_seen VALUES (?,?,?) ON CONFLICT(host_id) DO UPDATE SET
                            last_window=MAX(last_window, excluded.last_window),
                            last_received=excluded.last_received""",
                       (hf.host_id, hf.window_start, received_at))

    def get_host_features(self, host_id: str, window_start: float) -> Optional[HostFeatures]:
        rows = self._all("SELECT data FROM host_features WHERE host_id=? AND window_start=?",
                         (host_id, window_start))
        return HostFeatures.model_validate_json(rows[0]["data"]) if rows else None

    def put_net_features(self, nf: NetFeatures, host_id: Optional[str]) -> None:
        self._exec("INSERT OR REPLACE INTO net_features VALUES (?,?,?,?)",
                   (nf.host_ip, nf.window_start, host_id, nf.model_dump_json()))

    def get_net_features(self, host_id: str, window_start: float) -> list[NetFeatures]:
        rows = self._all("SELECT data FROM net_features WHERE host_id=? AND window_start=?",
                         (host_id, window_start))
        return [NetFeatures.model_validate_json(r["data"]) for r in rows]

    # ---------- scores (one row per evaluated window, for the risk chart) ----------
    def put_score(self, host_id: str, ws: float, risk: float, level: str,
                  host_rule: float, net_rule: float, ml: float) -> None:
        self._exec("INSERT OR REPLACE INTO scores VALUES (?,?,?,?,?,?,?)",
                   (host_id, ws, risk, level, host_rule, net_rule, ml))

    def get_score(self, host_id: str, ws: float) -> Optional[dict]:
        rows = self._all("SELECT * FROM scores WHERE host_id=? AND window_start=?", (host_id, ws))
        return dict(rows[0]) if rows else None

    def list_scores(self, host_id: Optional[str] = None, limit: int = 300) -> list[dict]:
        if host_id:
            rows = self._all("SELECT * FROM scores WHERE host_id=? ORDER BY window_start DESC LIMIT ?",
                             (host_id, limit))
        else:
            rows = self._all("SELECT * FROM scores ORDER BY window_start DESC LIMIT ?", (limit,))
        return [dict(r) for r in reversed(rows)]

    def list_hosts(self) -> list[dict]:
        """last_seen = newest window start (agent clock); last_received = when the engine got
        the last window (engine clock, None for data stored before host_seen existed)."""
        rows = self._all("""SELECT f.host_id, MAX(f.window_start) AS last_seen, s.last_received
                            FROM host_features f LEFT JOIN host_seen s ON s.host_id = f.host_id
                            GROUP BY f.host_id""")
        return [dict(r) for r in rows]

    # ---------- alerts ----------
    def save_alert(self, alert: Alert, last_window: float, seen_window: float,
                   calm_windows: int, created_at: float) -> None:
        self._exec(
            """INSERT INTO alerts(alert_id, host_id, first_window, last_window, seen_window,
                                  calm_windows, status, data, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(alert_id) DO UPDATE SET last_window=excluded.last_window,
                 seen_window=excluded.seen_window, calm_windows=excluded.calm_windows,
                 status=excluded.status, data=excluded.data""",
            (alert.alert_id, alert.host_id, alert.window_start, last_window, seen_window,
             calm_windows, alert.status.value, alert.model_dump_json(), created_at))

    def _alert_row(self, row: sqlite3.Row) -> dict:
        d = dict(row)
        d["alert"] = Alert.model_validate_json(d.pop("data"))
        return d

    def get_alert_row(self, alert_id: str) -> Optional[dict]:
        rows = self._all("SELECT * FROM alerts WHERE alert_id=?", (alert_id,))
        return self._alert_row(rows[0]) if rows else None

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        row = self.get_alert_row(alert_id)
        return row["alert"] if row else None

    def list_alerts(self, status: Optional[str] = None, host_id: Optional[str] = None) -> list[Alert]:
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        if status:
            sql += " AND status=?"; args.append(status)
        if host_id:
            sql += " AND host_id=?"; args.append(host_id)
        sql += " ORDER BY created_at DESC, rowid DESC"
        return [self._alert_row(r)["alert"] for r in self._all(sql, tuple(args))]

    def active_alert_row(self, host_id: str, min_last_window: float) -> Optional[dict]:
        """Most recent open/contained/confirmed alert of the host whose last suspicious window is recent."""
        rows = self._all(
            """SELECT * FROM alerts WHERE host_id=? AND status IN ('open','contained','confirmed')
               AND last_window>=? ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (host_id, min_last_window))
        return self._alert_row(rows[0]) if rows else None

    def set_alert_status(self, alert_id: str, status: str) -> None:
        row = self.get_alert_row(alert_id)
        if row is None:
            return
        alert = row["alert"].model_copy(update={"status": AlertStatus(status)})
        self.save_alert(alert, row["last_window"], row["seen_window"],
                        row["calm_windows"], row["created_at"])

    # ---------- actions ----------
    def add_action(self, action: Action) -> None:
        self._exec(
            "INSERT INTO actions(action_id, alert_id, host_id, type, status, data) VALUES (?,?,?,?,?,?)",
            (action.action_id, action.alert_id, action.host_id, action.type.value, "pending",
             action.model_dump_json()))

    def get_action(self, action_id: str) -> Optional[dict]:
        rows = self._all("SELECT * FROM actions WHERE action_id=?", (action_id,))
        if not rows:
            return None
        d = dict(rows[0])
        d["action"] = Action.model_validate_json(d.pop("data"))
        return d

    def list_action_rows(self, alert_id: str) -> list[dict]:
        rows = self._all("SELECT * FROM actions WHERE alert_id=? ORDER BY seq", (alert_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["action"] = Action.model_validate_json(d.pop("data"))
            out.append(d)
        return out

    def deliver_actions(self, host_id: str, now: float, redeliver_after: float) -> list[Action]:
        """Actions waiting for the agent: pending ones, plus delivered ones with no result for too long."""
        with self.lock:
            rows = self.conn.execute(
                """SELECT * FROM actions WHERE host_id=? AND
                   (status='pending' OR (status='delivered' AND delivered_at<=?)) ORDER BY seq""",
                (host_id, now - redeliver_after)).fetchall()
            for r in rows:
                self.conn.execute("UPDATE actions SET status='delivered', delivered_at=? WHERE seq=?",
                                  (now, r["seq"]))
            self.conn.commit()
        return [Action.model_validate_json(r["data"]) for r in rows]

    def cancel_pending(self, alert_id: str, keep_types: tuple = (), only_types: tuple = ()) -> int:
        """Cancel actions of an alert that were queued but not yet sent to the agent
        (all of them except keep_types, or only those of only_types)."""
        sql, args = "UPDATE actions SET status='cancelled' WHERE alert_id=? AND status='pending'", [alert_id]
        if keep_types:
            sql += f" AND type NOT IN ({','.join('?' for _ in keep_types)})"
            args += list(keep_types)
        if only_types:
            sql += f" AND type IN ({','.join('?' for _ in only_types)})"
            args += list(only_types)
        return self._exec(sql, tuple(args)).rowcount

    def find_actions(self, host_id: str, type_: str) -> list[dict]:
        """Every action of one type for a host (all alerts), oldest first."""
        rows = self._all("SELECT * FROM actions WHERE host_id=? AND type=? ORDER BY seq", (host_id, type_))
        out = []
        for r in rows:
            d = dict(r)
            d["action"] = Action.model_validate_json(d.pop("data"))
            out.append(d)
        return out

    def set_action_result(self, result: ActionResult) -> bool:
        cur = self._exec("UPDATE actions SET status=?, ok=?, result=? WHERE action_id=? AND status='delivered'",
                         ("done" if result.ok else "failed", int(result.ok),
                          result.model_dump_json(), result.action_id))
        return cur.rowcount > 0

    def close(self) -> None:
        """Close the database connection (useful for clean shutdown and restart tests)."""
        with self.lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # ---------- timeline ----------
    def add_timeline(self, ev: TimelineEvent) -> None:
        self._exec("INSERT INTO timeline(ts, host_id, alert_id, kind, data) VALUES (?,?,?,?,?)",
                   (ev.ts, ev.host_id, ev.alert_id, ev.kind.value, ev.model_dump_json()))

    def attach_timeline(self, host_id: str, alert_id: str, since: float, kinds: tuple) -> int:
        """Give an alert_id to the host's unattached events of these kinds with ts >= since."""
        marks = ",".join("?" for _ in kinds)
        return self._exec(
            f"""UPDATE timeline SET alert_id=?, data=json_set(data, '$.alert_id', ?)
                WHERE host_id=? AND alert_id IS NULL AND ts>=? AND kind IN ({marks})""",
            (alert_id, alert_id, host_id, since, *kinds)).rowcount

    def list_timeline(self, alert_id: str) -> list[TimelineEvent]:
        rows = self._all("SELECT data FROM timeline WHERE alert_id=? ORDER BY ts, id", (alert_id,))
        return [TimelineEvent.model_validate_json(r["data"]) for r in rows]

    # ---------- allowlist ----------
    def allow(self, key: str, now: float) -> None:
        self._exec("INSERT OR IGNORE INTO allowlist VALUES (?,?)", (key, now))

    def is_allowed(self, key: str) -> bool:
        return bool(self._all("SELECT 1 FROM allowlist WHERE key=?", (key,)))

    def list_allowlist(self) -> list[dict]:
        return [dict(r) for r in self._all("SELECT key, added_at FROM allowlist ORDER BY added_at DESC")]

    def disallow(self, key: str) -> bool:
        return self._exec("DELETE FROM allowlist WHERE key=?", (key,)).rowcount > 0
