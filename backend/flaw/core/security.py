from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import bcrypt
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from flaw.config import get_settings

JWT_ALGORITHM = "HS256"

SENSITIVE_FIELD_NAMES = {
    "password",
    "pass",
    "passwd",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "set-cookie",
    "private_key",
    "client_secret",
    "master_key",
    "session_id",
    "x-api-key",
}

SECRET_TEXT_PATTERNS = [
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\r\n\s]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Set-Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(X-Api-Key\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)([?&](?:token|key|api_key|secret|password|auth|access_token)=)[^&\s]+"), r"\1[REDACTED]"),
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user_id: str, email: str, expires_minutes: int | None = None) -> str:
    settings = get_settings()
    now = utcnow()
    exp = now + timedelta(minutes=expires_minutes or settings.access_token_expire_minutes)
    payload = {
        "sub": user_id,
        "email": email,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def create_refresh_token(user_id: str) -> str:
    settings = get_settings()
    now = utcnow()
    exp = now + timedelta(days=settings.refresh_token_expire_days)
    payload = {
        "sub": user_id,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def decode_token(token: str, expected_type: str = "access") -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(token, settings.secret_key, algorithms=[JWT_ALGORITHM])
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload


def generate_api_token() -> tuple[str, str, str]:
    """Return (raw_token, token_prefix, sha256_hash)."""
    raw = f"flaw_{secrets.token_urlsafe(32)}"
    return raw, raw[:12], hash_token(raw)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _derive_aes_key() -> bytes:
    master = get_settings().master_key.encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"flaw-credential-vault-v1",
        info=b"aes-256-gcm-key",
    )
    return hkdf.derive(master)


def encrypt_secret(payload: dict[str, Any]) -> str:
    key = _derive_aes_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, b"flaw-cred-v1")
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(encrypted_blob: str) -> dict[str, Any]:
    key = _derive_aes_key()
    aesgcm = AESGCM(key)
    raw = base64.urlsafe_b64decode(encrypted_blob.encode("ascii"))
    if len(raw) < 13:
        raise ValueError("Corrupted encrypted credential payload")
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = aesgcm.decrypt(nonce, ciphertext, b"flaw-cred-v1")
    return json.loads(plaintext.decode("utf-8"))


def mask_secret_preview(payload: dict[str, Any]) -> str:
    keys = sorted(payload.keys())
    if not keys:
        return "empty"
    parts = []
    for k in keys[:3]:
        val = str(payload.get(k, ""))
        if len(val) <= 4:
            masked = "****"
        else:
            masked = f"{val[:2]}***{val[-2:]}"
        parts.append(f"{k}={masked}")
    return ", ".join(parts)


def redact_secrets(value: Any) -> Any:
    """Recursively sanitize sensitive fields and patterns before display or export."""
    if isinstance(value, str):
        out = value
        for pattern, replacement in SECRET_TEXT_PATTERNS:
            out = pattern.sub(replacement, out)
        return out
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() in SENSITIVE_FIELD_NAMES:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_local: bool) -> bool:
    if str(ip_obj) in {"169.254.169.254", "fd00:ec2::254"}:
        return True
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if not allow_local and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return True
    return False


def validate_outbound_url(url: str, *, allow_local: bool = False) -> str:
    """Validate URLs against SSRF vectors (metadata IPs, private nets, non-HTTP schemes)."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Disallowed URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")

    host = parsed.hostname.lower().strip(".")
    if host in {"169.254.169.254", "metadata.google.internal", "metadata"}:
        raise ValueError("Cloud metadata endpoints are strictly forbidden")
    if not allow_local and host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        raise ValueError("Loopback targets are blocked unless explicitly enabled for local services")

    try:
        ip = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip, allow_local=allow_local):
            raise ValueError(f"Disallowed target IP address: {host}")
        return url
    except ValueError as exc:
        if "Disallowed" in str(exc):
            raise

    # Attempt DNS resolution if possible; fail closed on private resolutions, allow unresolved in offline tests
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0].split("%")[0]
            ip = ipaddress.ip_address(addr)
            if _is_forbidden_ip(ip, allow_local=allow_local):
                raise ValueError(f"Hostname {host} resolved to disallowed IP {addr}")
    except socket.gaierror:
        pass
    return url


def sign_webhook_payload(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    if not signature_header:
        return False
    expected = sign_webhook_payload(secret, body)
    return hmac.compare_digest(expected, signature_header.strip())


SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(filename: str) -> str:
    base = Path(filename).name.strip() or "evidence.bin"
    cleaned = SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    return cleaned[:120] or "evidence.bin"


def ensure_safe_storage_path(base_dir: str | Path, relative_name: str) -> Path:
    root = Path(base_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidate = (root / relative_name).resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("Path traversal detected")
    return candidate


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
