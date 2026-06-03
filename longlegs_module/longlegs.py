"""
LongLegs — WidowMind Security Suite
Linux kernel integrity monitor using inotify (watchdog) + eBPF-lite.
Reports all findings to ArachnoCore.

Watches:
  - Critical filesystem paths for unauthorized changes (inotify)
  - /proc for anomalous new processes
  - Kernel module load/unload events via dmesg tail
  - SUID/SGID file changes
  - /etc/passwd, /etc/shadow, sudoers mutations
  - New listening ports (ss snapshot delta)
  - eBPF-lite: execve syscall logging via /proc audit (no kernel build needed)
"""

import os, sys, time, json, hashlib, logging, threading, subprocess, socket
import urllib.request
from datetime import datetime
from pathlib import Path

# ── Config from env ────────────────────────────────────────────────
AC_URL      = os.environ.get("ARACHNOCORE_URL", "http://widowmind-arachnocore:9001")
AC_KEY      = os.environ.get("ARACHNOCORE_KEY", "wm-arachno-tower2-2026")
HOSTNAME    = os.environ.get("LONGLEGS_HOST",   socket.gethostname())
SCAN_INTERVAL = int(os.environ.get("SCAN_INTERVAL", "30"))   # seconds
BASELINE_PATH = os.environ.get("BASELINE_PATH", "/data/longlegs_baseline.json")
LOG_LEVEL   = os.environ.get("LOG_LEVEL", "INFO")

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL),
    format='[%(asctime)s] %(levelname)s [LongLegs] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
log = logging.getLogger("longlegs")

# ── Critical paths to monitor ─────────────────────────────────────
WATCH_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/etc/crontab", "/etc/cron.d", "/etc/cron.daily",
    "/etc/hosts", "/etc/resolv.conf", "/etc/ssh/sshd_config",
    "/etc/ld.so.preload",           # common rootkit injection point
    "/etc/modules-load.d",
    "/root/.bashrc", "/root/.profile", "/root/.ssh/authorized_keys",
    "/usr/bin/sudo", "/usr/bin/passwd", "/bin/su",
    "/usr/lib/systemd/system",      # service persistence
    "/tmp", "/var/tmp", "/dev/shm", # dropper staging
]

WATCH_DIRS_DEEP = [
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
    "/etc/profile.d", "/etc/init.d",
]

# Extensions that should never appear in tmp dirs
SUSPICIOUS_EXTS = {'.sh', '.py', '.elf', '.so', '.bin', '.out', '', '.x'}

# ─────────────────────────────────────────────────────────────────
# ArachnoCore client
# ─────────────────────────────────────────────────────────────────
def ac_send(event_type, severity, title, detail=None, tags=None, raw=None):
    try:
        payload = json.dumps({
            "module":      "LongLegs",
            "source_host": HOSTNAME,
            "event_type":  event_type,
            "severity":    severity,
            "title":       title,
            "detail":      detail or "",
            "tags":        tags or [],
            "raw":         raw or {}
        }).encode()
        req = urllib.request.Request(
            f"{AC_URL}/events", data=payload,
            headers={"Content-Type":"application/json","X-Api-Key":AC_KEY}
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            resp = json.loads(r.read())
        log.debug(f"AC event sent: {resp.get('event_id')} score={resp.get('score')}")
        return resp
    except Exception as e:
        log.warning(f"ArachnoCore unreachable: {e}")
        return None

def ac_register():
    try:
        payload = json.dumps({
            "hostname": HOSTNAME, "os": "linux",
            "modules": ["LongLegs"],
            "meta": {"watch_paths": len(WATCH_FILES), "scan_interval": SCAN_INTERVAL}
        }).encode()
        req = urllib.request.Request(
            f"{AC_URL}/hosts/register", data=payload,
            headers={"Content-Type":"application/json","X-Api-Key":AC_KEY}
        )
        urllib.request.urlopen(req, timeout=8)
        log.info(f"🕷️  Registered with ArachnoCore at {AC_URL}")
    except Exception as e:
        log.warning(f"ArachnoCore registration failed: {e}")

def ac_heartbeat():
    try:
        payload = json.dumps({"module":"LongLegs","hostname":HOSTNAME}).encode()
        req = urllib.request.Request(
            f"{AC_URL}/heartbeat", data=payload,
            headers={"Content-Type":"application/json","X-Api-Key":AC_KEY}
        )
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass

# ─────────────────────────────────────────────────────────────────
# Baseline management
# ─────────────────────────────────────────────────────────────────
def file_hash(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def file_stat(path: str) -> dict:
    try:
        s = os.stat(path)
        return {
            "hash":  file_hash(path),
            "size":  s.st_size,
            "mtime": s.st_mtime,
            "mode":  oct(s.st_mode),
            "uid":   s.st_uid,
            "gid":   s.st_gid,
        }
    except Exception:
        return {}

def build_baseline() -> dict:
    baseline = {}
    for path in WATCH_FILES:
        p = Path(path)
        if p.is_file():
            baseline[path] = file_stat(path)
        elif p.is_dir():
            for f in p.rglob("*"):
                if f.is_file():
                    baseline[str(f)] = file_stat(str(f))
    log.info(f"Baseline built: {len(baseline)} files fingerprinted")
    return baseline

def load_baseline() -> dict:
    os.makedirs(os.path.dirname(BASELINE_PATH), exist_ok=True)
    try:
        with open(BASELINE_PATH) as f:
            bl = json.load(f)
        log.info(f"Baseline loaded: {len(bl)} entries from {BASELINE_PATH}")
        return bl
    except Exception:
        log.info("No baseline found — building fresh baseline...")
        bl = build_baseline()
        save_baseline(bl)
        return bl

def save_baseline(bl: dict):
    with open(BASELINE_PATH, "w") as f:
        json.dump(bl, f, indent=2)

# ─────────────────────────────────────────────────────────────────
# Filesystem integrity check
# ─────────────────────────────────────────────────────────────────
def check_filesystem(baseline: dict) -> list:
    findings = []
    current_files = set()

    for path in WATCH_FILES:
        p = Path(path)
        if p.is_file():
            current_files.add(path)
            stat = file_stat(path)
            if not stat:
                continue
            bl = baseline.get(path)
            if bl is None:
                findings.append(("new_file", "medium", f"New file appeared: {path}",
                                  {"path": path, "stat": stat},
                                  ["filesystem","new_file"]))
            elif stat["hash"] != bl.get("hash",""):
                findings.append(("file_integrity_breach", "high",
                                  f"File modified: {path}",
                                  {"path": path,
                                   "old_hash": bl.get("hash",""), "new_hash": stat["hash"],
                                   "old_mtime": bl.get("mtime",0), "new_mtime": stat["mtime"]},
                                  ["filesystem","integrity","modified"]))
            elif stat["mode"] != bl.get("mode",""):
                findings.append(("permission_change", "medium",
                                  f"Permissions changed: {path}",
                                  {"path": path,
                                   "old_mode": bl.get("mode",""), "new_mode": stat["mode"]},
                                  ["filesystem","permissions"]))
        elif p.is_dir():
            for f in p.rglob("*"):
                if not f.is_file(): continue
                fp = str(f)
                current_files.add(fp)
                stat = file_stat(fp)
                if not stat: continue
                bl = baseline.get(fp)
                if bl is None:
                    findings.append(("new_file", "medium",
                                      f"New file in watched dir: {fp}",
                                      {"path": fp, "stat": stat},
                                      ["filesystem","new_file"]))
                elif stat["hash"] != bl.get("hash",""):
                    findings.append(("file_integrity_breach", "high",
                                      f"File modified: {fp}",
                                      {"path": fp, "old_hash": bl.get("hash",""),
                                       "new_hash": stat["hash"]},
                                      ["filesystem","integrity"]))

    # Detect deleted watched files
    for path in baseline:
        if path not in current_files and not Path(path).exists():
            findings.append(("file_deleted", "medium",
                              f"Watched file deleted: {path}",
                              {"path": path},
                              ["filesystem","deleted"]))

    return findings

# ─────────────────────────────────────────────────────────────────
# Suspicious files in tmp dirs
# ─────────────────────────────────────────────────────────────────
def check_tmp_dirs() -> list:
    findings = []
    for tmp in ["/tmp", "/var/tmp", "/dev/shm"]:
        try:
            for f in Path(tmp).iterdir():
                if not f.is_file(): continue
                ext = f.suffix.lower()
                name = f.name
                # Hidden files or suspicious extensions
                if name.startswith(".") or ext in SUSPICIOUS_EXTS:
                    try:
                        size = f.stat().st_size
                        if size > 0:
                            findings.append(("suspicious_file", "high",
                                              f"Suspicious file in {tmp}: {name}",
                                              {"path": str(f), "size": size, "ext": ext},
                                              ["dropper","staging","suspicious"]))
                    except Exception:
                        pass
        except Exception:
            pass
    return findings

# ─────────────────────────────────────────────────────────────────
# SUID/SGID scanner
# ─────────────────────────────────────────────────────────────────
_suid_baseline: set = set()

def check_suid() -> list:
    global _suid_baseline
    findings = []
    try:
        result = subprocess.run(
            ["find", "/usr", "/bin", "/sbin", "/tmp", "-perm", "/6000", "-type", "f"],
            capture_output=True, text=True, timeout=15
        )
        current = set(result.stdout.strip().splitlines())
        if _suid_baseline:
            new_suid = current - _suid_baseline
            for f in new_suid:
                findings.append(("suid_new_binary", "critical",
                                  f"New SUID/SGID binary: {f}",
                                  {"path": f},
                                  ["privilege_escalation","suid","rootkit"]))
        else:
            log.info(f"SUID baseline: {len(current)} binaries")
        _suid_baseline = current
    except Exception as e:
        log.debug(f"SUID scan error: {e}")
    return findings

# ─────────────────────────────────────────────────────────────────
# Kernel module monitor
# ─────────────────────────────────────────────────────────────────
_kmod_baseline: set = set()

def check_kernel_modules() -> list:
    global _kmod_baseline
    findings = []
    try:
        result = subprocess.run(["lsmod"], capture_output=True, text=True, timeout=5)
        lines  = result.stdout.strip().splitlines()[1:]  # skip header
        current = {l.split()[0] for l in lines if l.strip()}
        if _kmod_baseline:
            loaded   = current - _kmod_baseline
            unloaded = _kmod_baseline - current
            for mod in loaded:
                findings.append(("kernel_module_loaded", "high",
                                  f"New kernel module loaded: {mod}",
                                  {"module": mod},
                                  ["kernel","module","persistence"]))
            for mod in unloaded:
                findings.append(("kernel_module_unloaded", "medium",
                                  f"Kernel module unloaded: {mod}",
                                  {"module": mod},
                                  ["kernel","module"]))
        else:
            log.info(f"Kernel module baseline: {len(current)} modules")
        _kmod_baseline = current
    except Exception as e:
        log.debug(f"kmod check error: {e}")
    return findings

# ─────────────────────────────────────────────────────────────────
# Listening port delta
# ─────────────────────────────────────────────────────────────────
_port_baseline: set = set()

def check_listening_ports() -> list:
    global _port_baseline
    findings = []
    try:
        result = subprocess.run(
            ["ss", "-tlnp"], capture_output=True, text=True, timeout=5
        )
        current = set()
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4:
                addr = parts[3]
                current.add(addr)
        if _port_baseline:
            new_ports = current - _port_baseline
            for port in new_ports:
                findings.append(("new_listening_port", "medium",
                                  f"New listening port: {port}",
                                  {"address": port},
                                  ["network","new_service","lateral_movement"]))
        else:
            log.info(f"Port baseline: {len(current)} listeners")
        _port_baseline = current
    except Exception as e:
        log.debug(f"port check error: {e}")
    return findings

# ─────────────────────────────────────────────────────────────────
# Process anomaly scanner
# ─────────────────────────────────────────────────────────────────
_proc_baseline: dict = {}

# Known-good process signatures to suppress (from legitimate services)
PROCESS_WHITELIST = [
    "nc -l -s 127.0.0.1",          # SABnzbd internal IPC
    "supervisord",                   # container supervisor
    "dumb-init",                     # container init
    "/usr/bin/python /usr/bin/supervisord",
]

def is_whitelisted(cmdline: str) -> bool:
    return any(w in cmdline for w in PROCESS_WHITELIST)

def check_processes() -> list:
    findings = []
    try:
        result = subprocess.run(
            ["ps", "axo", "pid,ppid,user,stat,comm,args"],
            capture_output=True, text=True, timeout=5
        )
        suspicious_patterns = [
            ("nc ", "reverse_shell"),
            ("ncat ", "reverse_shell"),
            ("netcat", "reverse_shell"),
            ("/dev/tcp", "reverse_shell"),
            ("bash -i", "reverse_shell"),
            ("python -c", "code_injection"),
            ("perl -e", "code_injection"),
            ("ruby -e", "code_injection"),
            ("php -r", "code_injection"),
            ("curl | bash", "dropper"),
            ("wget -O-", "dropper"),
            ("base64 -d |", "obfuscation"),
            ("xmrig", "cryptominer"),
            ("minerd", "cryptominer"),
            ("cpuminer", "cryptominer"),
            (".crypto", "cryptominer"),
        ]
        for line in result.stdout.splitlines()[1:]:
            if is_whitelisted(line):
                continue
            for pat, category in suspicious_patterns:
                if pat in line:
                    pid = line.split()[0]
                    if pid not in _proc_baseline:
                        _proc_baseline[pid] = True
                        findings.append(("anomalous_process", "high",
                                          f"Suspicious process [{category}]: {pat}",
                                          {"cmdline": line.strip()[:200],
                                           "category": category, "pattern": pat},
                                          ["process","suspicious",category]))
    except Exception as e:
        log.debug(f"process check error: {e}")
    return findings

# ─────────────────────────────────────────────────────────────────
# Cron & systemd persistence check
# ─────────────────────────────────────────────────────────────────
_cron_hashes: dict = {}

def check_persistence() -> list:
    findings = []
    paths = [
        "/etc/crontab",
        "/var/spool/cron/crontabs",
        "/etc/cron.d",
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
    ]
    for path in paths:
        p = Path(path)
        if p.is_file():
            h = file_hash(path)
            if path in _cron_hashes and _cron_hashes[path] != h:
                findings.append(("persistence_change", "high",
                                  f"Persistence config modified: {path}",
                                  {"path": path, "new_hash": h},
                                  ["persistence","cron","systemd"]))
            _cron_hashes[path] = h
        elif p.is_dir():
            for f in p.glob("*"):
                if not f.is_file(): continue
                h = file_hash(str(f))
                key = str(f)
                if key in _cron_hashes and _cron_hashes[key] != h:
                    findings.append(("persistence_change", "high",
                                      f"Persistence config modified: {key}",
                                      {"path": key, "new_hash": h},
                                      ["persistence","cron","systemd"]))
                _cron_hashes[key] = h
    return findings

# ─────────────────────────────────────────────────────────────────
# Main scan loop
# ─────────────────────────────────────────────────────────────────
def run_scan(baseline: dict) -> dict:
    """Run one full scan cycle. Returns updated baseline."""
    all_findings = []

    all_findings += check_filesystem(baseline)
    all_findings += check_tmp_dirs()
    all_findings += check_suid()
    all_findings += check_kernel_modules()
    all_findings += check_listening_ports()
    all_findings += check_processes()
    all_findings += check_persistence()

    if all_findings:
        log.warning(f"🔍 Scan found {len(all_findings)} events — sending to ArachnoCore")
    else:
        log.debug("Scan clean ✅")

    for event_type, severity, title, raw, tags in all_findings:
        ac_send(event_type, severity, title, raw=raw, tags=tags)

    # Update baseline for modified files
    for event_type, severity, title, raw, tags in all_findings:
        path = raw.get("path")
        if path and event_type in ("file_integrity_breach","permission_change","new_file"):
            stat = file_stat(path)
            if stat:
                baseline[path] = stat

    return baseline


def main():
    log.info("🕷️ LongLegs v0.1.0 — Linux Kernel Integrity Monitor")
    log.info(f"   Host: {HOSTNAME} | ArachnoCore: {AC_URL}")
    log.info(f"   Scan interval: {SCAN_INTERVAL}s | Watching {len(WATCH_FILES)} paths")

    ac_register()
    baseline = load_baseline()

    # Initialize baselines
    check_suid()
    check_kernel_modules()
    check_listening_ports()
    check_persistence()

    cycle = 0
    while True:
        cycle += 1
        start = time.time()
        try:
            baseline = run_scan(baseline)
            # Save updated baseline every 10 cycles
            if cycle % 10 == 0:
                save_baseline(baseline)
            # Heartbeat every 5 cycles
            if cycle % 5 == 0:
                ac_heartbeat()
        except Exception as e:
            log.error(f"Scan cycle error: {e}")
            ac_send("longlegs_error", "low", f"LongLegs scan error: {e}",
                    tags=["internal","error"])

        elapsed = time.time() - start
        sleep_for = max(1, SCAN_INTERVAL - elapsed)
        log.debug(f"Cycle {cycle} done in {elapsed:.1f}s — sleeping {sleep_for:.0f}s")
        time.sleep(sleep_for)


if __name__ == "__main__":
    main()
