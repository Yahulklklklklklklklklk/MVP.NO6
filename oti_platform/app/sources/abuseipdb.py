from datetime import datetime, timedelta

import requests

from .base import BaseSourceAdapter


class AbuseIPDBAdapter(BaseSourceAdapter):
    def query(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type != "ip":
            raise ValueError("AbuseIPDB only supports IP indicators")

        api_key = self.get_api_key()
        timeout_seconds = self.get_timeout_seconds(8)

        headers = {
            "Accept": "application/json",
            "Key": api_key or "",
        }
        url = self.get_base_url("https://api.abuseipdb.com/api/v2/check").strip()

        params = {
            "ipAddress": indicator,
            "maxAgeInDays": 90,
            "verbose": "",
        }

        try:
            resp = requests.get(url, headers=headers, params=params, timeout=timeout_seconds)
            resp.raise_for_status()
            payload = resp.json().get("data", {})
        except requests.RequestException as exc:
            raise RuntimeError(f"AbuseIPDB 查询失败: {exc}") from exc

        score = int(payload.get("abuseConfidenceScore", 0) or 0)
        if score >= 80:
            severity = "high"
        elif score >= 30:
            severity = "medium"
        else:
            severity = "low"

        summary = (
            f"AbuseIPDB 信誉分 {score}，"
            f"总报告数 {payload.get('totalReports', 0)}，"
            f"最后报告时间 {payload.get('lastReportedAt') or '无'}"
        )

        raw_json = {
            "ipAddress": payload.get("ipAddress"),
            "abuseConfidenceScore": payload.get("abuseConfidenceScore"),
            "countryCode": payload.get("countryCode"),
            "usageType": payload.get("usageType"),
            "isp": payload.get("isp"),
            "domain": payload.get("domain"),
            "hostnames": payload.get("hostnames"),
            "totalReports": payload.get("totalReports"),
            "lastReportedAt": payload.get("lastReportedAt"),
            "isWhitelisted": payload.get("isWhitelisted"),
        }

        return {
            "source_name": "abuseipdb",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": summary,
            "raw_json": raw_json,
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=12),
        }