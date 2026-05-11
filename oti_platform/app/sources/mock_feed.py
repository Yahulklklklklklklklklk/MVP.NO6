from datetime import datetime, timedelta

from .base import BaseSourceAdapter


class MockFeedAdapter(BaseSourceAdapter):
    def query(self, indicator: str, indicator_type: str) -> dict:
        text = (indicator or "").lower()

        suspicious = self._is_suspicious(indicator, indicator_type, text)
        severity = self._decide_severity(suspicious, indicator_type, text)
        summary = self._build_summary(indicator, indicator_type, suspicious, severity)

        return {
            "source_name": "mock_feed",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "severity": severity,
            "summary": summary,
            "raw_json": {
                "mock": True,
                "indicator": indicator,
                "indicator_type": indicator_type,
                "verdict": severity,
                "suspicious": suspicious,
            },
            "fetched_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=24),
        }

    def _is_suspicious(self, indicator: str, indicator_type: str, text: str) -> bool:
        common_keywords = [
            "mal",
            "phish",
            "verify",
            "update",
            "invoice",
            "login",
            "secure",
            "bank",
            "alert",
            "payload",
            "download",
            "bot",
            "c2",
        ]

        if indicator.endswith("8") or indicator.endswith("9"):
            return True

        if any(keyword in text for keyword in common_keywords):
            return True

        if indicator_type == "filename":
            bad_exts = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".jar", ".msi")
            if text.endswith(bad_exts):
                return True

        if indicator_type == "email":
            suspicious_mail_words = ["verify", "security", "alert", "account", "invoice", "support", "update"]
            if any(word in text for word in suspicious_mail_words):
                return True

        return False

    def _decide_severity(self, suspicious: bool, indicator_type: str, text: str) -> str:
        if not suspicious:
            return "low"

        if indicator_type == "filename":
            if text.endswith((".exe", ".scr", ".bat", ".cmd", ".ps1")):
                return "high"
            return "medium"

        if indicator_type == "email":
            return "medium"

        if indicator_type == "url":
            return "high"

        if indicator_type in {"md5", "sha1", "sha256"}:
            return "high"

        return "high"

    def _build_summary(
        self,
        indicator: str,
        indicator_type: str,
        suspicious: bool,
        severity: str,
    ) -> str:
        if indicator_type == "email":
            if suspicious:
                return f"MockFeed 判断邮箱 {indicator} 存在社工或钓鱼诱导特征，建议结合邮件头与投递链进一步分析。"
            return f"MockFeed 未发现邮箱 {indicator} 的明显恶意特征，建议继续结合上下文验证。"

        if indicator_type == "filename":
            if suspicious:
                return f"MockFeed 判断文件名 {indicator} 具备可疑投递特征，需结合文件哈希、行为沙箱结果进一步确认。"
            return f"MockFeed 未发现文件名 {indicator} 的明显恶意特征，建议结合样本来源继续核验。"

        if indicator_type == "url":
            if suspicious:
                return f"MockFeed 判断链接 {indicator} 可能涉及恶意载荷投递、仿冒登录或诱导跳转。"
            return f"MockFeed 未发现链接 {indicator} 的明显恶意证据。"

        if indicator_type == "domain":
            if suspicious:
                return f"MockFeed 判断域名 {indicator} 存在可疑通信或钓鱼伪装特征。"
            return f"MockFeed 未发现域名 {indicator} 的明显恶意证据。"

        if indicator_type == "ip":
            if suspicious:
                return f"MockFeed 判断 IP {indicator} 具备可疑扫描、回连或异常访问特征。"
            return f"MockFeed 未发现 IP {indicator} 的明显恶意证据。"

        if indicator_type in {"md5", "sha1", "sha256"}:
            if suspicious:
                return f"MockFeed 判断哈希 {indicator} 关联样本具备较高可疑性，建议结合沙箱与多源结果进一步确认。"
            return f"MockFeed 未发现哈希 {indicator} 的明显恶意证据。"

        if suspicious:
            return f"MockFeed 判断 {indicator} 存在较高可疑性，当前风险等级为 {severity}。"
        return f"MockFeed 未发现 {indicator} 的明显恶意证据。"