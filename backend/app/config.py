from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_user_data_dir() -> Path:
    if sys.platform == "win32":
        root = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        return root / "TraceLens"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "TraceLens"
    root = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    return root / "tracelens"


IS_FROZEN = bool(getattr(sys, "frozen", False))
BASE_DIR = Path(__file__).resolve().parents[2]
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR)) if IS_FROZEN else BASE_DIR
_DEFAULT_STATE_ROOT = _default_user_data_dir() if IS_FROZEN else BASE_DIR

ENV_PATH = Path(os.environ.get("TRACELENS_ENV_PATH") or (_DEFAULT_STATE_ROOT / ".env"))
DATA_DIR = Path(os.environ.get("TRACELENS_DATA_DIR") or (_DEFAULT_STATE_ROOT / "data"))
DB_PATH = DATA_DIR / "tracelens.db"

FREE_KEY_SPECS: list[dict[str, str]] = [
    {
        "field": "emailrep_api_key",
        "env_var": "EMAILREP_API_KEY",
        "label": "EmailRep.io API Key",
        "tier": "Optional Free Tier",
        "description": "Higher rate limit for email reputation, leak flags, and profile summaries (works keyless at low volume).",
        "url": "https://emailrep.io/key",
    },
    {
        "field": "github_token",
        "env_var": "GITHUB_TOKEN",
        "label": "GitHub Personal Access Token",
        "tier": "Optional Free Token",
        "description": "Public read-only token raises GitHub search rate limits from 10 to 30 req/min.",
        "url": "https://github.com/settings/tokens",
    },
    {
        "field": "veriphone_api_key",
        "env_var": "VERIPHONE_API_KEY",
        "label": "Veriphone API Key",
        "tier": "Optional Free Tier",
        "description": "Live phone carrier, line type, and region verification using Veriphone's free quota.",
        "url": "https://veriphone.io/",
    },
    {
        "field": "abstract_phone_api_key",
        "env_var": "ABSTRACT_PHONE_API_KEY",
        "label": "Abstract Phone Validation Key",
        "tier": "Optional Free Tier",
        "description": "Live carrier and line-type lookup via Abstract API's free tier.",
        "url": "https://www.abstractapi.com/api/phone-validation-api",
    },
    {
        "field": "numverify_api_key",
        "env_var": "NUMVERIFY_API_KEY",
        "label": "Numverify API Key",
        "tier": "Optional Free Tier",
        "description": "Live international phone number validation and carrier lookup (free tier).",
        "url": "https://numverify.com/",
    },
]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ENV_PATH),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    emailrep_api_key: str = ""
    github_token: str = ""
    veriphone_api_key: str = ""
    abstract_phone_api_key: str = ""
    numverify_api_key: str = ""

    default_phone_region: str = "IN"
    module_timeout_seconds: int = 18
    cache_ttl_minutes: int = 60
    holehe_timeout_seconds: int = 90
    holehe_concurrency: int = 3
    holehe_delay_ms: int = 450

    app_name: str = "TraceLens"
    app_version: str = "2.0.0"

    def get_key_value(self, env_var: str | None) -> str:
        if not env_var:
            return ""
        mapping = {
            "EMAILREP_API_KEY": self.emailrep_api_key,
            "GITHUB_TOKEN": self.github_token,
            "VERIPHONE_API_KEY": self.veriphone_api_key,
            "ABSTRACT_PHONE_API_KEY": self.abstract_phone_api_key,
            "NUMVERIFY_API_KEY": self.numverify_api_key,
        }
        return (mapping.get(env_var) or "").strip()

    def public_summary(self) -> dict[str, Any]:
        keys = []
        for spec in FREE_KEY_SPECS:
            raw_val = (getattr(self, spec["field"], "") or "").strip()
            keys.append(
                {
                    **spec,
                    "configured": bool(raw_val),
                    "preview": _mask_secret(raw_val) if raw_val else "",
                }
            )
        return {
            "pricing_model": "100% Free (No paid APIs required)",
            "keys": keys,
            "default_phone_region": self.default_phone_region,
            "module_timeout_seconds": self.module_timeout_seconds,
            "cache_ttl_minutes": self.cache_ttl_minutes,
            "holehe_timeout_seconds": self.holehe_timeout_seconds,
            "holehe_concurrency": self.holehe_concurrency,
            "holehe_delay_ms": self.holehe_delay_ms,
        }


def _mask_secret(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}{'•' * min(10, len(value) - 6)}{value[-3:]}"


def _sanitize_env_value(value: str) -> str:
    return value.replace("\r", "").replace("\n", "").strip()


def write_env_updates(updates: dict[str, str | int]) -> Settings:
    existing: dict[str, str] = {}
    if ENV_PATH.exists():
        loaded = dotenv_values(ENV_PATH)
        for k, v in loaded.items():
            if k and v is not None:
                existing[k] = str(v)

    for key, val in updates.items():
        clean_val = _sanitize_env_value(str(val))
        existing[key] = clean_val
        os.environ[key] = clean_val

    ordered_keys = [
        "EMAILREP_API_KEY",
        "GITHUB_TOKEN",
        "VERIPHONE_API_KEY",
        "ABSTRACT_PHONE_API_KEY",
        "NUMVERIFY_API_KEY",
        "DEFAULT_PHONE_REGION",
        "MODULE_TIMEOUT_SECONDS",
        "CACHE_TTL_MINUTES",
        "HOLEHE_TIMEOUT_SECONDS",
        "HOLEHE_CONCURRENCY",
        "HOLEHE_DELAY_MS",
    ]
    lines = [
        "# TraceLens local environment (auto-managed, gitignored)",
        "# All configured services are free or optional free-tier keys.",
        "",
    ]
    written = set()
    for k in ordered_keys:
        lines.append(f"{k}={existing.get(k, '')}")
        written.add(k)
    for k, v in existing.items():
        if k not in written:
            lines.append(f"{k}={v}")

    ENV_PATH.parent.mkdir(parents=True, exist_ok=True)
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(ENV_PATH, 0o600)
    except OSError:
        pass
    return Settings()


_settings_instance: Settings | None = None


def get_settings() -> Settings:
    global _settings_instance
    if _settings_instance is None:
        _settings_instance = Settings()
    return _settings_instance


def reload_settings(new_settings: Settings) -> Settings:
    global _settings_instance
    _settings_instance = new_settings
    return _settings_instance
