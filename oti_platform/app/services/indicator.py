import ipaddress
import re
from urllib.parse import urlparse

MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_PATTERN = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")

DOMAIN_PATTERN = re.compile(
    r"^(?!-)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$"
)

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$"
)

FILENAME_PATTERN = re.compile(
    r"^[A-Za-z0-9_\-(). ]+\.(exe|dll|scr|bat|cmd|ps1|js|vbs|zip|rar|7z|doc|docx|xls|xlsx|pdf|txt|rtf|hta|jar|msi|apk|iso)$",
    re.IGNORECASE,
)


def _normalize_obfuscation(value: str) -> str:
    value = re.sub(r"^hxxps://", "https://", value, flags=re.IGNORECASE)
    value = re.sub(r"^hxxp://", "http://", value, flags=re.IGNORECASE)

    value = value.replace("[.]", ".")
    value = value.replace("(.)", ".")
    value = value.replace("{.}", ".")
    return value


def is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def is_ip(value: str) -> bool:
    return is_ipv4(value) or is_ipv6(value)


def is_md5(value: str) -> bool:
    return bool(MD5_PATTERN.fullmatch(value))


def is_sha1(value: str) -> bool:
    return bool(SHA1_PATTERN.fullmatch(value))


def is_sha256(value: str) -> bool:
    return bool(SHA256_PATTERN.fullmatch(value))


def is_email(value: str) -> bool:
    return bool(EMAIL_PATTERN.fullmatch(value))


def is_domain(value: str) -> bool:
    if not value:
        return False
    if is_ip(value):
        return False
    if is_email(value):
        return False
    return bool(DOMAIN_PATTERN.fullmatch(value))


def is_url(value: str) -> bool:
    if not value:
        return False
    try:
        parsed = urlparse(value)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def is_filename(value: str) -> bool:
    if not value:
        return False

    if is_url(value) or is_email(value) or is_domain(value) or is_ip(value):
        return False

    if "/" in value or "\\" in value:
        return False

    return bool(FILENAME_PATTERN.fullmatch(value))


def normalize_indicator(value: str) -> str:
    if value is None:
        return ""

    value = value.strip()
    if not value:
        return ""

    value = value.strip("\"'")
    value = _normalize_obfuscation(value)

    # URL 保持原样，只做去混淆
    if is_url(value):
        return value

    # 域名 / 邮箱统一小写，便于缓存命中
    lowered = value.lower()
    if is_email(lowered):
        return lowered
    if is_domain(lowered):
        return lowered

    return value


def detect_indicator_type(value: str) -> str:
    value = normalize_indicator(value)
    if not value:
        return "unknown"

    if is_url(value):
        return "url"

    # IPv4 / IPv6 统一归到 ip
    if is_ip(value):
        return "ip"

    if is_md5(value):
        return "md5"

    if is_sha1(value):
        return "sha1"

    if is_sha256(value):
        return "sha256"

    if is_email(value):
        return "email"

    if is_domain(value):
        return "domain"

    if is_filename(value):
        return "filename"

    return "unknown"