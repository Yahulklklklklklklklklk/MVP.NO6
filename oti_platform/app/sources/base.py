from abc import ABC, abstractmethod


class BaseSourceAdapter(ABC):
    def __init__(self, config):
        self.config = config

    def get_timeout_seconds(self, default: int = 8) -> int:
        value = getattr(self.config, "timeout_seconds", default) if self.config else default
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(1, value)

    def get_retry_times(self, default: int = 0) -> int:
        value = getattr(self.config, "retry_times", default) if self.config else default
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(0, value)

    def get_base_url(self, default: str) -> str:
        if self.config and getattr(self.config, "base_url", None):
            return str(self.config.base_url).strip()
        return default

    def get_api_key(self) -> str | None:
        if self.config and getattr(self.config, "api_key", None):
            return str(self.config.api_key).strip()
        return None

    @abstractmethod
    def query(self, indicator: str, indicator_type: str) -> dict:
        raise NotImplementedError