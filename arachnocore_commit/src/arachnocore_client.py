"""
ArachnoCore Python client — drop into any WidowMind module.
Usage:
    from arachnocore_client import ArachnoCoreClient
    ac = ArachnoCoreClient("http://arachnocore:9001", api_key="...")
    ac.send_event(module="LongLegs", source_host="tower2",
                  event_type="file_integrity_breach", severity="high",
                  title="Checksums changed: /etc/passwd")
"""

import urllib.request, json, time

class ArachnoCoreClient:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip('/')
        self.api_key  = api_key

    def _post(self, path: str, body: dict) -> dict:
        data = json.dumps(body).encode()
        req  = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type":"application/json","X-Api-Key":self.api_key}
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    def _get(self, path: str) -> dict:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            headers={"X-Api-Key":self.api_key}
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    def register(self, hostname: str, os_name: str = "linux", modules: list = None, meta: dict = None) -> dict:
        return self._post("/hosts/register", {
            "hostname": hostname, "os": os_name,
            "modules": modules or [], "meta": meta or {}
        })

    def send_event(self, module: str, source_host: str, event_type: str,
                   title: str, severity: str = "info",
                   detail: str = None, raw: dict = None, tags: list = None) -> dict:
        return self._post("/events", {
            "module": module, "source_host": source_host,
            "event_type": event_type, "title": title,
            "severity": severity, "detail": detail,
            "raw": raw or {}, "tags": tags or []
        })

    def heartbeat(self, module: str, hostname: str) -> dict:
        req = urllib.request.Request(
            f"{self.base_url}/heartbeat?module={module}&hostname={hostname}",
            data=b'{}',
            headers={"Content-Type":"application/json","X-Api-Key":self.api_key}
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def get_trust(self, hostname: str) -> dict:
        return self._get(f"/intel/trust/{hostname}")

    def summary(self) -> dict:
        return self._get("/intel/summary")

    def dashboard(self) -> dict:
        return self._get("/dashboard")
