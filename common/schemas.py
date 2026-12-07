"""SHARED CONTRACTS (frozen on day 1).

Every data format that crosses a boundary between two members lives here.
Changing this file needs a PR approved by the two other members.
The producer's tests validate their output against these models; the consumer's
tests load the matching example in contracts/examples/.
"""
from __future__ import annotations

from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


# ---------- C2: process reference ----------
class ProcRef(BaseModel):
    """(host_id, pid, create_time) identifies a process. Never act on a PID alone."""
    pid: int
    create_time: float
    name: str
    exe: Optional[str] = None
    cmdline: list[str] = Field(default_factory=list)
    username: Optional[str] = None
    write_bytes: int = 0
    files_touched: int = 0


# ---------- C1: host features (agent -> engine, training) ----------
class HostFeatures(BaseModel):
    host_id: str
    window_start: float
    window_end: float
    files_modified: int = 0
    files_created: int = 0
    files_deleted: int = 0
    files_renamed: int = 0
    ext_changes: int = 0
    distinct_dirs: int = 0
    bytes_written: int = 0
    mean_write_entropy: float = 0.0
    high_entropy_writes: int = 0
    canary_hits: int = 0
    ransom_note_seen: bool = False
    top_procs: list[ProcRef] = Field(default_factory=list)
    agent_version: str = "0.1.0"


# ---------- C3: network features (netsensor -> engine) ----------
class NetFeatures(BaseModel):
    host_ip: str
    window_start: float
    window_end: float
    smb_write_ops: int = 0
    smb_rename_ops: int = 0
    smb_delete_ops: int = 0
    smb_distinct_files: int = 0
    smb_bytes: int = 0
    dns_queries: int = 0
    dns_nxdomain_ratio: float = 0.0
    new_dst_ips: int = 0


# ---------- C5: model features and metadata (A -> C) ----------
# Numeric HostFeatures columns the model uses, IN THIS ORDER. Frozen on day 1.
FEATURE_ORDER: list[str] = [
    "files_modified",
    "files_created",
    "files_deleted",
    "files_renamed",
    "ext_changes",
    "distinct_dirs",
    "bytes_written",
    "mean_write_entropy",
    "high_entropy_writes",
]


class ModelMeta(BaseModel):
    """Content of ml/model/meta.json."""
    feature_order: list[str]
    transform: str = "log1p+standard"
    thr_low: float
    thr_high: float
    trained_on: str
    sklearn_version: str


# ---------- C6: alert (engine -> dashboard, eval) ----------
class Level(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    open = "open"
    contained = "contained"
    confirmed = "confirmed"
    false_positive = "false_positive"
    released = "released"


class Alert(BaseModel):
    alert_id: str
    host_id: str
    window_start: float
    risk: float = Field(ge=0.0, le=1.0)
    level: Level
    host_rule_score: float = 0.0
    net_rule_score: float = 0.0
    ml_score: float = 0.0
    reasons: list[str] = Field(default_factory=list)
    target: Optional[ProcRef] = None
    status: AlertStatus = AlertStatus.open


# ---------- C7 / C8: response actions (engine -> executor -> engine) ----------
class ActionType(str, Enum):
    suspend = "suspend"
    resume = "resume"
    kill = "kill"
    quarantine = "quarantine"
    release_quarantine = "release_quarantine"
    isolate = "isolate"
    release_isolation = "release_isolation"


class Action(BaseModel):
    action_id: str
    alert_id: str
    host_id: str
    type: ActionType
    target: Optional[ProcRef] = None
    created_at: float


class ActionResult(BaseModel):
    action_id: str
    ok: bool
    detail: str = ""
    evidence_path: Optional[str] = None
    finished_at: float


# ---------- C9: timeline ----------
class TimelineKind(str, Enum):
    canary_hit = "canary_hit"
    burst = "burst"
    rule_fired = "rule_fired"
    ml_anomaly = "ml_anomaly"
    alert_raised = "alert_raised"
    action_requested = "action_requested"
    action_done = "action_done"
    verdict = "verdict"
    released = "released"


class TimelineEvent(BaseModel):
    ts: float
    host_id: str
    alert_id: Optional[str] = None
    kind: TimelineKind
    summary: str
    data: dict = Field(default_factory=dict)


# ---------- C10: analyst verdict ----------
class Verdict(BaseModel):
    verdict: Literal["confirmed", "false_positive"]
