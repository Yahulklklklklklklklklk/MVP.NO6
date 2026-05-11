from datetime import datetime, timedelta

import requests

from .base import BaseSourceAdapter


class MISPAdapter(BaseSourceAdapter):
    DEFAULT_URL = "https://misppriv.circl.lu"

    def query(self, indicator: str, indicator_type: str) -> dict:
        base_url = self.get_base_url(self.DEFAULT_URL).rstrip("/")
        api_key = self.get_api_key()
        timeout_seconds = self.get_timeout_seconds(8)

        url = f"{base_url}/attributes/restSearch"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if api_key:
            headers["Authorization"] = api_key

        payload = {
            "returnFormat": "json",
            "value": indicator,
        }

        try:
            response = requests.post(url, json=payload, headers=headers, timeout=timeout_seconds)
            response.raise_for_status()
            data = response.json()
        except requests.RequestException as exc:
            raise RuntimeError(f"MISP 查询失败: {exc}") from exc

        attributes = []
        if isinstance(data, dict):
            response_obj = data.get("response", {})
            if isinstance(response_obj, dict):
                attributes = response_obj.get("Attribute", []) or []
            elif isinstance(response_obj, list):
                attributes = response_obj

        hit_count = len(attributes)

        if hit_count >= 5:
            severity = "high"
        elif hit_count >= 1:
            severity = "medium"
        else:
            severity = "low"

        filtered = []
        for item in attributes[:10]:
            if not isinstance(item, dict):
                continue
            filtered.append(
                {
                    "id": item.get("id"),
                    "type": item.get("type"),
                    "category": item.get("category"),
                    "value": item.get("value"),
                    "comment": item.get("comment"),
                    "to_ids": item.get("to_ids"),
                    "timestamp": item.get("timestamp"),
                }
            )

        return {
            "source_name": "misp",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": f"MISP 返回 {hit_count} 条相关属性",
            "raw_json": {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "hit_count": hit_count,
                "attributes": filtered,
            },
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=12),
        }