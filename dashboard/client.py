"""Owner: C. Thin client for the engine API used by the dashboard (sends the analyst token)."""
from typing import Optional

import requests

from common.config import analyst_token, load_config


class Api:
    def __init__(self, cfg: Optional[dict] = None) -> None:
        cfg = cfg or load_config()
        self.url = cfg["engine"]["url"]
        self.headers = {"X-RG-Token": analyst_token(cfg)}

    def _get(self, path: str, **params):
        r = requests.get(f"{self.url}{path}", headers=self.headers, params=params or None, timeout=3)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str, body: Optional[dict] = None):
        r = requests.post(f"{self.url}{path}", headers=self.headers, json=body, timeout=3)
        r.raise_for_status()
        return r.json()

    def hosts(self) -> list[dict]:
        return self._get("/v1/hosts")

    def scores(self, host_id: Optional[str] = None, limit: int = 300) -> list[dict]:
        params = {"limit": limit}
        if host_id:
            params["host_id"] = host_id
        return self._get("/v1/scores", **params)

    def alerts(self, status: Optional[str] = None) -> list[dict]:
        return self._get("/v1/alerts", **({"status": status} if status else {}))

    def timeline(self, alert_id: str) -> list[dict]:
        return self._get(f"/v1/alerts/{alert_id}/timeline")

    def actions(self, alert_id: str) -> list[dict]:
        return self._get(f"/v1/alerts/{alert_id}/actions")

    def verdict(self, alert_id: str, verdict: str) -> dict:
        return self._post(f"/v1/alerts/{alert_id}/verdict", {"verdict": verdict})

    def release_host(self, host_id: str) -> dict:
        return self._post(f"/v1/hosts/{host_id}/release")

    def status(self) -> dict:
        return self._get("/v1/status")

    def allowlist(self) -> list[dict]:
        return self._get("/v1/allowlist")

    def remove_allowlist(self, key: str) -> dict:
        r = requests.delete(f"{self.url}/v1/allowlist", headers=self.headers, params={"key": key}, timeout=3)
        r.raise_for_status()
        return r.json()
