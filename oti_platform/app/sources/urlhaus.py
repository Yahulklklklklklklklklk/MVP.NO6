from datetime import datetime, timedelta

import requests

from .base import BaseSourceAdapter


class URLhausAdapter(BaseSourceAdapter):
    def query(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type not in {"domain", "url"}:
            raise ValueError("URLhaus only supports domain/url")

        api_key = self.get_api_key()
        timeout_seconds = self.get_timeout_seconds(8)
        base_url = self.get_base_url("https://urlhaus-api.abuse.ch/v1").rstrip("/")

        headers = {}
        if api_key:
            headers["Auth-Key"] = api_key

        if indicator_type == "url":
            endpoint = f"{base_url}/url/"
            data = {"url": indicator}
        else:
            endpoint = f"{base_url}/host/"
            data = {"host": indicator}

        try:
            resp = requests.post(endpoint, headers=headers, data=data, timeout=timeout_seconds)
            resp.raise_for_status()
            payload = resp.json()
        except requests.RequestException as exc:
            raise RuntimeError(f"URLhaus 查询失败: {exc}") from exc

        query_status = payload.get("query_status")
        if query_status and query_status not in {"ok", "ok_results"}:
            return {
                "source_name": "urlhaus",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "severity": "low",
                "summary": f"URLhaus 未命中（status={query_status}）",
                "raw_json": payload,
                "fetched_at": datetime.utcnow(),
                "expires_at": datetime.utcnow() + timedelta(hours=12),
            }

        severity = "high"
        summary = "URLhaus 命中恶意 URL/域名分发情报"

        raw_json = {
            "query_status": payload.get("query_status"),
            "url_status": payload.get("url_status"),
            "host": payload.get("host"),
            "url": payload.get("url"),
            "threat": payload.get("threat"),
            "tags": payload.get("tags"),
            "blacklists": payload.get("blacklists"),
            "payloads": payload.get("payloads"),
        }

        return {
            "source_name": "urlhaus",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": summary,
            "raw_json": raw_json,
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=12),
        }