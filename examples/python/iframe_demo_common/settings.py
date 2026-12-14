from __future__ import annotations

import os
from dataclasses import dataclass


def _env(name: str, default: str | None = None) -> str | None:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v.strip()


def _env_bool(name: str, default: bool = False) -> bool:
    v = _env(name)
    if v is None:
        return default
    return v.lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class DemoSettings:
    """Runtime config for one demo client process."""

    client_label: str
    listen_port: int
    auth_public_origin: str
    auth_api_base: str
    oauth_client_id: str
    oauth_client_secret: str | None
    tenant_id: str
    jwt_audience: str
    sqlite_path: str
    flask_secret: str
    is_confidential: bool
    use_auth_proxy: bool

    @staticmethod
    def load_confidential_9999() -> "DemoSettings":
        public = _env("AUTH_PUBLIC_ORIGIN", "http://localhost:8080")
        internal = _env("AUTH_API_BASE", "http://127.0.0.1:8080")
        cid = _env("CLIENT_9999_ID")
        secret = _env("CLIENT_9999_SECRET")
        tid = _env("TENANT_ID")
        if not cid or not secret or not tid:
            raise SystemExit(
                "Set CLIENT_9999_ID, CLIENT_9999_SECRET, TENANT_ID (see .env.iframe.example)"
            )
        aud = _env("JWT_AUDIENCE_9999", cid)
        return DemoSettings(
            client_label="confidential @ :9999",
            listen_port=int(_env("DEMO_PORT_9999", "9999")),
            auth_public_origin=public.rstrip("/"),
            auth_api_base=internal.rstrip("/"),
            oauth_client_id=cid,
            oauth_client_secret=secret,
            tenant_id=tid,
            jwt_audience=aud,
            sqlite_path=_env("SQLITE_PATH", "iframe_demo.sqlite3"),
            flask_secret=_env("FLASK_SECRET_KEY", "dev-change-me-iframe-demo"),
            is_confidential=True,
            use_auth_proxy=_env_bool("DEMO_AUTH_PROXY", False),
        )

    @staticmethod
    def load_public_9898() -> "DemoSettings":
        public = _env("AUTH_PUBLIC_ORIGIN", "http://localhost:8080")
        internal = _env("AUTH_API_BASE", "http://127.0.0.1:8080")
        cid = _env("CLIENT_9898_ID")
        tid = _env("TENANT_ID")
        if not cid or not tid:
            raise SystemExit("Set CLIENT_9898_ID, TENANT_ID (see .env.iframe.example)")
        aud = _env("JWT_AUDIENCE_9898", cid)
        return DemoSettings(
            client_label="public @ :9898",
            listen_port=int(_env("DEMO_PORT_9898", "9898")),
            auth_public_origin=public.rstrip("/"),
            auth_api_base=internal.rstrip("/"),
            oauth_client_id=cid,
            oauth_client_secret=None,
            tenant_id=tid,
            jwt_audience=aud,
            sqlite_path=_env("SQLITE_PATH", "iframe_demo.sqlite3"),
            flask_secret=_env("FLASK_SECRET_KEY", "dev-change-me-iframe-demo"),
            is_confidential=False,
            use_auth_proxy=_env_bool("DEMO_AUTH_PROXY", False),
        )

    @staticmethod
    def _load_public_demo(
        *,
        port: int,
        client_label: str,
        client_id_env: str,
        audience_env: str,
        default_port: str,
    ) -> "DemoSettings":
        public = _env("AUTH_PUBLIC_ORIGIN", "http://localhost:8080")
        internal = _env("AUTH_API_BASE", "http://127.0.0.1:8080")
        cid = _env(client_id_env)
        tid = _env("TENANT_ID")
        if not cid or not tid:
            raise SystemExit(
                f"Set {client_id_env}, TENANT_ID (see .env.iframe.701x.example)"
            )
        aud = _env(audience_env, cid)
        return DemoSettings(
            client_label=client_label,
            listen_port=int(_env(f"DEMO_PORT_{port}", default_port)),
            auth_public_origin=public.rstrip("/"),
            auth_api_base=internal.rstrip("/"),
            oauth_client_id=cid,
            oauth_client_secret=None,
            tenant_id=tid,
            jwt_audience=aud,
            sqlite_path=_env("SQLITE_PATH", "iframe_demo.sqlite3"),
            flask_secret=_env("FLASK_SECRET_KEY", "dev-change-me-iframe-demo"),
            is_confidential=False,
            use_auth_proxy=_env_bool("DEMO_AUTH_PROXY", True),
        )

    @staticmethod
    def load_demo_7010() -> "DemoSettings":
        return DemoSettings._load_public_demo(
            port=7010,
            client_label="login-only @ :7010",
            client_id_env="CLIENT_7010_ID",
            audience_env="JWT_AUDIENCE_7010",
            default_port="7010",
        )

    @staticmethod
    def load_demo_7011() -> "DemoSettings":
        return DemoSettings._load_public_demo(
            port=7011,
            client_label="register+email @ :7011",
            client_id_env="CLIENT_7011_ID",
            audience_env="JWT_AUDIENCE_7011",
            default_port="7011",
        )

    @staticmethod
    def load_demo_7012() -> "DemoSettings":
        return DemoSettings._load_public_demo(
            port=7012,
            client_label="register+email+MFA @ :7012",
            client_id_env="CLIENT_7012_ID",
            audience_env="JWT_AUDIENCE_7012",
            default_port="7012",
        )

    @staticmethod
    def load_demo_7013() -> "DemoSettings":
        return DemoSettings._load_public_demo(
            port=7013,
            client_label="dev portal client @ :7013",
            client_id_env="CLIENT_7013_ID",
            audience_env="JWT_AUDIENCE_7013",
            default_port="7013",
        )
