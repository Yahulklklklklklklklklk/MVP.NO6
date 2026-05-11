from datetime import datetime, timedelta

import requests

from .base import BaseSourceAdapter


class CIRCLHashlookupAdapter(BaseSourceAdapter):
    def query(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type not in {"md5", "sha1", "sha256"}:
            raise ValueError("CIRCL hashlookup only supports md5/sha1/sha256")

        timeout_seconds = self.get_timeout_seconds(8)
        base_url = self.get_base_url("https://hashlookup.circl.lu").rstrip("/")
        url = f"{base_url}/lookup/{indicator_type}/{indicator}"

        try:
            resp = requests.get(url, headers={"accept": "application/json"}, timeout=timeout_seconds)
            if resp.status_code == 404:
                return {
                    "source_name": "circl_hashlookup",
                    "indicator": indicator,
                    "indicator_type": indicator_type,
                    "severity": "low",
                    "summary": "CIRCL hashlookup 未命中该哈希",
                    "raw_json": {"found": False},
                    "fetched_at": datetime.utcnow(),
                    "expires_at": datetime.utcnow() + timedelta(hours=12),
                }
            resp.raise_for_status()
            payload = resp.json()
        except requests.RequestException as exc:
            raise RuntimeError(f"CIRCL hashlookup 查询失败: {exc}") from exc

        trust = payload.get("hashlookup:trust")
        if isinstance(trust, (int, float)):
            if trust < 30:
                severity = "high"
            elif trust < 50:
                severity = "medium"
            else:
                severity = "low"
        else:
            severity = "low"

        summary = f"CIRCL hashlookup 已命中，trust={trust if trust is not None else 'unknown'}"

        return {
            "source_name": "circl_hashlookup",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": summary,
            "raw_json": payload,
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=12),
        }