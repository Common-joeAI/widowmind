"""
ArachnoCore — WidowMind Security Suite
Central AI hub: event bus, threat scoring, behavioral intelligence, module sync.
"Every bite makes it smarter."
"""

import os, json, time, hashlib, logging, sqlite3, threading, asyncio
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Header, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn

# ── Logging ────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
log = logging.getLogger("arachnocore")

DB_PATH  = os.environ.get("AC_DB_PATH",  "/data/arachnocore.db")
API_KEY  = os.environ.get("AC_API_KEY",  "arachno-secret-change-me")
VERSION  = "0.1.0"

# ── Severity → numeric score ───────────────────────────────────────
SEVERITY_SCORE = {"info": 0, "low": 10, "medium": 30, "high": 60, "critical": 100}

# ─────────────────────────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────────────────────────
def db_connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def db_init(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS events (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id    TEXT UNIQUE NOT NULL,
        module      TEXT NOT NULL,
        source_host TEXT NOT NULL,
        event_type  TEXT NOT NULL,
        severity    TEXT NOT NULL DEFAULT 'info',
        score       INTEGER DEFAULT 0,
        title       TEXT NOT NULL,
        detail      TEXT,
        raw         TEXT,
        tags        TEXT DEFAULT '[]',
        resolved    INTEGER DEFAULT 0,
        created_at  REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS hosts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        hostname    TEXT UNIQUE NOT NULL,
        os          TEXT,
        modules     TEXT DEFAULT '[]',
        trust_score INTEGER DEFAULT 100,
        last_seen   REAL NOT NULL,
        meta        TEXT DEFAULT '{}'
    );

    CREATE TABLE IF NOT EXISTS threat_models (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT UNIQUE NOT NULL,
        version     INTEGER DEFAULT 1,
        rules       TEXT NOT NULL,
        updated_at  REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS verdicts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id    TEXT NOT NULL,
        verdict     TEXT NOT NULL,
        confidence  REAL DEFAULT 0.0,
        reasoning   TEXT,
        action      TEXT,
        created_at  REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lessons (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint TEXT UNIQUE NOT NULL,
        pattern     TEXT NOT NULL,
        outcome     TEXT,
        weight      REAL DEFAULT 1.0,
        hits        INTEGER DEFAULT 1,
        created_at  REAL NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_host     ON events(source_host);
    CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
    CREATE INDEX IF NOT EXISTS idx_events_module   ON events(module);
    CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(created_at);
    """)
    conn.commit()

# global connection (thread-safe with check_same_thread=False + lock)
_db_lock = threading.Lock()
_db_conn = None

def get_db():
    global _db_conn
    if _db_conn is None:
        _db_conn = db_connect()
        db_init(_db_conn)
    return _db_conn

# ─────────────────────────────────────────────────────────────────
# Scoring engine
# ─────────────────────────────────────────────────────────────────
def compute_score(event_type: str, severity: str, tags: list) -> int:
    base = SEVERITY_SCORE.get(severity.lower(), 10)

    # Type multipliers
    multipliers = {
        "rootkit_detected":        3.0,
        "kernel_module_changed":   2.5,
        "privilege_escalation":    2.5,
        "malware_detected":        2.8,
        "intrusion_detected":      2.2,
        "port_scan":               1.5,
        "file_integrity_breach":   2.0,
        "anomalous_process":       1.8,
        "registry_mutation":       1.7,
        "network_exfil":           2.6,
        "auth_bruteforce":         1.6,
        "policy_violation":        1.2,
        "configuration_drift":     1.1,
        "info":                    0.5,
    }
    mult = multipliers.get(event_type, 1.0)

    tag_bonus = 0
    high_risk_tags = {"lateral_movement","persistence","exfiltration","c2","rootkit","zero_day"}
    for t in tags:
        if t.lower() in high_risk_tags:
            tag_bonus += 15

    return min(100, int(base * mult) + tag_bonus)

def update_host_trust(conn, hostname: str, score: int, resolved: bool = False):
    """Adjust host trust score based on event severity."""
    with _db_lock:
        row = conn.execute("SELECT trust_score FROM hosts WHERE hostname=?", (hostname,)).fetchone()
        if row is None:
            return
        current = row["trust_score"]
        if resolved:
            new_score = min(100, current + max(1, score // 20))
        else:
            penalty = max(1, score // 10)
            new_score = max(0, current - penalty)
        conn.execute("UPDATE hosts SET trust_score=?, last_seen=? WHERE hostname=?",
                     (new_score, time.time(), hostname))
        conn.commit()

def auto_verdict(event_type: str, score: int, tags: list) -> Dict:
    """Rule-based fast-path verdict. AI verdicts are a future enhancement."""
    if score >= 90:
        verdict, action = "CRITICAL_THREAT",   "isolate_host"
    elif score >= 60:
        verdict, action = "HIGH_THREAT",        "alert_admin"
    elif score >= 30:
        verdict, action = "MEDIUM_THREAT",      "monitor_closely"
    elif score >= 10:
        verdict, action = "LOW_THREAT",         "log_and_watch"
    else:
        verdict, action = "BENIGN",             "none"

    confidence = min(0.95, 0.5 + (score / 200))
    return {
        "verdict":    verdict,
        "confidence": round(confidence, 3),
        "action":     action,
        "reasoning":  f"Score {score}/100 from event_type={event_type}, tags={tags}"
    }

# ─────────────────────────────────────────────────────────────────
# Pydantic models
# ─────────────────────────────────────────────────────────────────
class ThreatEvent(BaseModel):
    module:      str
    source_host: str
    event_type:  str
    severity:    str = "info"
    title:       str
    detail:      Optional[str] = None
    raw:         Optional[Dict] = None
    tags:        List[str] = []

class HostRegister(BaseModel):
    hostname: str
    os:       str = "unknown"
    modules:  List[str] = []
    meta:     Dict[str, Any] = {}

class ResolveEvent(BaseModel):
    event_id: str
    note:     Optional[str] = None

class LearnLesson(BaseModel):
    pattern:     str
    outcome:     str
    weight:      float = 1.0

# ─────────────────────────────────────────────────────────────────
# FastAPI app
# ─────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    db = get_db()
    log.info(f"🕷️  ArachnoCore v{VERSION} online — WidowMind Security Hub")
    log.info(f"   DB: {DB_PATH}")
    log.info(f"   Ready to receive events from all modules.")
    yield
    log.info("ArachnoCore shutting down.")

app = FastAPI(
    title="ArachnoCore",
    description="WidowMind Security Suite — Central AI Hub",
    version=VERSION,
    lifespan=lifespan
)

app.add_middleware(CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── Auth ──────────────────────────────────────────────────────────
def require_auth(x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

# ─────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────

@app.get("/")
def root():
    return {
        "system": "ArachnoCore",
        "version": VERSION,
        "tagline": "Every bite makes it smarter.",
        "modules_supported": ["LongLegs","Trapdoor","Huntsman","Recluse","CamelGate","SunSpider","BananaShield","WolfTrace"],
        "status": "online"
    }

@app.get("/health")
def health():
    db = get_db()
    with _db_lock:
        event_count   = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        host_count    = db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        open_threats  = db.execute("SELECT COUNT(*) FROM events WHERE resolved=0 AND severity NOT IN ('info','low')").fetchone()[0]
    return {
        "status":       "healthy",
        "events_total": event_count,
        "hosts":        host_count,
        "open_threats": open_threats,
        "uptime_since": datetime.utcnow().isoformat()
    }

# ── Host registration ─────────────────────────────────────────────
@app.post("/hosts/register", status_code=201)
def register_host(body: HostRegister, x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        db.execute("""
            INSERT INTO hosts (hostname, os, modules, trust_score, last_seen, meta)
            VALUES (?,?,?,100,?,?)
            ON CONFLICT(hostname) DO UPDATE SET
                os=excluded.os, modules=excluded.modules,
                last_seen=excluded.last_seen, meta=excluded.meta
        """, (body.hostname, body.os,
              json.dumps(body.modules), time.time(),
              json.dumps(body.meta)))
        db.commit()
    log.info(f"🖥️  Host registered: {body.hostname} [{body.os}] modules={body.modules}")
    return {"ok": True, "hostname": body.hostname}

@app.get("/hosts")
def list_hosts(x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        rows = db.execute("SELECT * FROM hosts ORDER BY trust_score ASC").fetchall()
    return {"hosts": [dict(r) for r in rows]}

@app.get("/hosts/{hostname}")
def get_host(hostname: str, x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        row = db.execute("SELECT * FROM hosts WHERE hostname=?", (hostname,)).fetchone()
    if not row:
        raise HTTPException(404, "Host not found")
    h = dict(row)
    # attach recent events
    with _db_lock:
        events = db.execute(
            "SELECT * FROM events WHERE source_host=? ORDER BY created_at DESC LIMIT 20",
            (hostname,)).fetchall()
    h["recent_events"] = [dict(e) for e in events]
    return h

# ── Event ingestion ───────────────────────────────────────────────
@app.post("/events", status_code=201)
def ingest_event(body: ThreatEvent,
                 background_tasks: BackgroundTasks,
                 x_api_key: str = Header(None)):
    require_auth(x_api_key)

    score    = compute_score(body.event_type, body.severity, body.tags)
    event_id = hashlib.sha256(
        f"{body.source_host}:{body.event_type}:{body.title}:{time.time()}".encode()
    ).hexdigest()[:16]

    db = get_db()
    with _db_lock:
        db.execute("""
            INSERT OR IGNORE INTO events
            (event_id, module, source_host, event_type, severity, score, title, detail, raw, tags, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (event_id, body.module, body.source_host, body.event_type,
              body.severity, score, body.title,
              body.detail, json.dumps(body.raw or {}),
              json.dumps(body.tags), time.time()))
        db.commit()

    background_tasks.add_task(process_event_bg, event_id, body, score)

    log.info(f"[{body.module}] {body.severity.upper()} {body.event_type} "
             f"from {body.source_host} — score={score} id={event_id}")

    verdict = auto_verdict(body.event_type, score, body.tags)
    return {
        "ok":       True,
        "event_id": event_id,
        "score":    score,
        "verdict":  verdict
    }

def process_event_bg(event_id: str, body: ThreatEvent, score: int):
    """Background: store verdict, update host trust, learn from pattern."""
    db   = get_db()
    verd = auto_verdict(body.event_type, score, body.tags)

    with _db_lock:
        db.execute("""
            INSERT INTO verdicts (event_id, verdict, confidence, reasoning, action, created_at)
            VALUES (?,?,?,?,?,?)
        """, (event_id, verd["verdict"], verd["confidence"],
              verd["reasoning"], verd["action"], time.time()))
        db.commit()

    update_host_trust(db, body.source_host, score)

    # Learn: fingerprint this pattern and increment hit count
    pattern_fp = hashlib.md5(
        f"{body.module}:{body.event_type}:{body.severity}".encode()
    ).hexdigest()
    with _db_lock:
        db.execute("""
            INSERT INTO lessons (fingerprint, pattern, outcome, weight, hits, created_at)
            VALUES (?,?,?,?,1,?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                hits=hits+1, weight=MIN(10.0, weight+0.1)
        """, (pattern_fp,
              f"{body.module}/{body.event_type}/{body.severity}",
              verd["verdict"], 1.0, time.time()))
        db.commit()

@app.get("/events")
def list_events(
    host:     Optional[str] = None,
    module:   Optional[str] = None,
    severity: Optional[str] = None,
    resolved: Optional[int] = None,
    limit:    int = 50,
    x_api_key: str = Header(None)
):
    require_auth(x_api_key)
    db = get_db()
    clauses, params = [], []
    if host:     clauses.append("source_host=?");  params.append(host)
    if module:   clauses.append("module=?");        params.append(module)
    if severity: clauses.append("severity=?");      params.append(severity)
    if resolved is not None:
        clauses.append("resolved=?"); params.append(resolved)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(min(limit, 500))
    with _db_lock:
        rows = db.execute(
            f"SELECT * FROM events {where} ORDER BY created_at DESC LIMIT ?",
            params).fetchall()
    return {"events": [dict(r) for r in rows], "count": len(rows)}

@app.post("/events/{event_id}/resolve")
def resolve_event(event_id: str, body: ResolveEvent,
                  x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        row = db.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Event not found")
        db.execute("UPDATE events SET resolved=1 WHERE event_id=?", (event_id,))
        db.commit()
    update_host_trust(db, row["source_host"], row["score"], resolved=True)
    log.info(f"✅ Event {event_id} resolved. Note: {body.note}")
    return {"ok": True, "event_id": event_id}

# ── Intelligence / scoring ────────────────────────────────────────
@app.get("/intel/summary")
def intel_summary(x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        total        = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        open_crit    = db.execute("SELECT COUNT(*) FROM events WHERE resolved=0 AND severity='critical'").fetchone()[0]
        open_high    = db.execute("SELECT COUNT(*) FROM events WHERE resolved=0 AND severity='high'").fetchone()[0]
        top_hosts    = db.execute("""
            SELECT source_host, COUNT(*) as cnt, MAX(score) as max_score
            FROM events WHERE resolved=0
            GROUP BY source_host ORDER BY max_score DESC LIMIT 5
        """).fetchall()
        top_types    = db.execute("""
            SELECT event_type, COUNT(*) as cnt
            FROM events GROUP BY event_type ORDER BY cnt DESC LIMIT 5
        """).fetchall()
        lessons_cnt  = db.execute("SELECT COUNT(*) FROM lessons").fetchone()[0]
        avg_trust    = db.execute("SELECT AVG(trust_score) FROM hosts").fetchone()[0]
    return {
        "total_events":      total,
        "open_critical":     open_crit,
        "open_high":         open_high,
        "top_threat_hosts":  [dict(r) for r in top_hosts],
        "top_event_types":   [dict(r) for r in top_types],
        "behavioral_lessons": lessons_cnt,
        "avg_host_trust":    round(avg_trust or 100, 1),
        "generated_at":      datetime.utcnow().isoformat()
    }

@app.get("/intel/trust/{hostname}")
def trust_score(hostname: str, x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        row = db.execute("SELECT trust_score, last_seen FROM hosts WHERE hostname=?",
                         (hostname,)).fetchone()
    if not row:
        raise HTTPException(404, "Host not found")
    score = row["trust_score"]
    tier = "HIGH" if score >= 80 else "MEDIUM" if score >= 50 else "LOW" if score >= 20 else "CRITICAL"
    return {
        "hostname":    hostname,
        "trust_score": score,
        "tier":        tier,
        "last_seen":   datetime.utcfromtimestamp(row["last_seen"]).isoformat()
    }

@app.get("/intel/lessons")
def get_lessons(limit: int = 50, x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        rows = db.execute(
            "SELECT * FROM lessons ORDER BY hits DESC, weight DESC LIMIT ?",
            (min(limit, 200),)).fetchall()
    return {"lessons": [dict(r) for r in rows], "count": len(rows)}

# ── Threat model broadcast ────────────────────────────────────────
@app.get("/models")
def list_threat_models(x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        rows = db.execute("SELECT * FROM threat_models ORDER BY updated_at DESC").fetchall()
    return {"models": [dict(r) for r in rows]}

@app.post("/models", status_code=201)
def push_threat_model(name: str, rules: Dict, x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        db.execute("""
            INSERT INTO threat_models (name, rules, updated_at)
            VALUES (?,?,?)
            ON CONFLICT(name) DO UPDATE SET
                rules=excluded.rules, version=version+1, updated_at=excluded.updated_at
        """, (name, json.dumps(rules), time.time()))
        db.commit()
    log.info(f"📦 Threat model updated: {name}")
    return {"ok": True, "name": name}

# ── Module heartbeat ──────────────────────────────────────────────
class HeartbeatBody(BaseModel):
    module:   Optional[str] = None
    hostname: Optional[str] = None

@app.post("/heartbeat")
def heartbeat(body: HeartbeatBody,
              x_api_key: str = Header(None)):
    require_auth(x_api_key)
    _module   = body.module   or "unknown"
    _hostname = body.hostname or "unknown"
    db = get_db()
    with _db_lock:
        db.execute("""
            INSERT INTO hosts (hostname, os, modules, trust_score, last_seen, meta)
            VALUES (?,?,?,100,?,?)
            ON CONFLICT(hostname) DO UPDATE SET last_seen=excluded.last_seen
        """, (_hostname, "unknown", json.dumps([_module]), time.time(), "{}"))
        db.commit()
    return {"ok": True, "module": _module, "hostname": _hostname, "ts": time.time()}

@app.post("/heartbeat/ping")
def heartbeat_query(module: str = "unknown", hostname: str = "unknown",
                    x_api_key: str = Header(None)):
    """Query-param variant for simple curl callers."""
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        db.execute("""
            INSERT INTO hosts (hostname, os, modules, trust_score, last_seen, meta)
            VALUES (?,?,?,100,?,?)
            ON CONFLICT(hostname) DO UPDATE SET last_seen=excluded.last_seen
        """, (hostname, "unknown", json.dumps([module]), time.time(), "{}"))
        db.commit()
    return {"ok": True, "module": module, "hostname": hostname, "ts": time.time()}

# ── Dashboard (human-readable JSON summary) ───────────────────────
@app.get("/dashboard")
def dashboard(x_api_key: str = Header(None)):
    require_auth(x_api_key)
    db = get_db()
    with _db_lock:
        hosts   = [dict(r) for r in db.execute("SELECT * FROM hosts ORDER BY trust_score ASC").fetchall()]
        recent  = [dict(r) for r in db.execute(
            "SELECT * FROM events WHERE resolved=0 ORDER BY score DESC, created_at DESC LIMIT 20"
        ).fetchall()]
        summary = db.execute("""
            SELECT severity, COUNT(*) as count FROM events WHERE resolved=0
            GROUP BY severity
        """).fetchall()
    return {
        "system":        "ArachnoCore",
        "version":       VERSION,
        "hosts":         hosts,
        "open_events":   recent,
        "severity_breakdown": {r["severity"]: r["count"] for r in summary},
        "generated_at":  datetime.utcnow().isoformat()
    }

# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("AC_PORT", 9001))
    log.info(f"Starting ArachnoCore on port {port}")
    uvicorn.run("arachnocore:app", host="0.0.0.0", port=port,
                reload=False, log_level="info")
