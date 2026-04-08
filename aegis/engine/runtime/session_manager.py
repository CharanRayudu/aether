"""Session Manager — Multi-role session management.

Manages authentication state for multiple roles simultaneously:

    Role        Session State
    ─────────   ────────────────────────────────
    anonymous   No cookies, no auth headers
    user        Cookie jar + bearer token
    admin       Cookie jar + admin token
    custom      Whatever credentials you configure

This enables the auth boundary graph to observe REAL access differences
between roles, not just infer them from status codes.

Usage:
    sm = SessionManager()
    sm.create_session("admin", token="Bearer admin-token-123")
    sm.create_session("user", cookies={"session": "user-sess-456"})
    
    session = sm.get_session("admin")
    # Apply session.headers and session.cookies to HTTP request
"""

from __future__ import annotations

import http.cookies
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.session_manager")


@dataclass
class Session:
    """Authentication session for a single role."""
    role: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    token: str = ""
    csrf_token: str = ""
    active: bool = True

    def __post_init__(self):
        """Auto-apply token as Authorization header if provided."""
        if self.token and "Authorization" not in self.headers:
            # Detect token format
            if self.token.startswith(("Bearer ", "Basic ", "Token ")):
                self.headers["Authorization"] = self.token
            else:
                self.headers["Authorization"] = f"Bearer {self.token}"

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "has_token": bool(self.token),
            "cookie_count": len(self.cookies),
            "header_count": len(self.headers),
            "active": self.active,
        }


class SessionManager:
    """Manages multiple auth sessions for role-aware testing.

    Usage:
        sm = SessionManager()
        
        # From config
        sm.load_from_config(config_dict)  
        # config_dict: {"roles": [{"name": "admin", "token": "...", "cookies": {...}}]}
        
        # Manual
        sm.create_session("admin", token="Bearer xyz")
        sm.create_session("user", cookies={"session": "abc"})
        
        # Use
        session = sm.get_session("admin")
    """

    def __init__(self):
        self._sessions: dict[str, Session] = {}
        # Always have an anonymous session
        self._sessions["anonymous"] = Session(role="anonymous")

    def create_session(self, role: str, token: str = "",
                        cookies: dict[str, str] = None,
                        headers: dict[str, str] = None,
                        csrf_token: str = "") -> Session:
        """Create a new named session."""
        session = Session(
            role=role,
            token=token,
            cookies=cookies or {},
            headers=headers or {},
            csrf_token=csrf_token,
        )
        self._sessions[role] = session
        logger.info(f"Session created: {role} (token={'yes' if token else 'no'}, cookies={len(session.cookies)})")
        return session

    def get_session(self, role: str) -> Optional[Session]:
        """Get session for a role, or anonymous if not found."""
        return self._sessions.get(role, self._sessions.get("anonymous"))

    def get_roles(self) -> list[str]:
        """Get all configured role names."""
        return list(self._sessions.keys())

    def has_role(self, role: str) -> bool:
        return role in self._sessions

    def update_cookies_from_header(self, role: str, set_cookie_header: str) -> None:
        """Parse Set-Cookie header and update session cookies."""
        session = self._sessions.get(role)
        if not session:
            return

        # Simple Set-Cookie parsing
        # Format: name=value; Path=/; HttpOnly; Secure
        parts = set_cookie_header.split(";")
        if parts:
            name_value = parts[0].strip()
            if "=" in name_value:
                name, value = name_value.split("=", 1)
                session.cookies[name.strip()] = value.strip()

    def update_token(self, role: str, token: str) -> None:
        """Update the auth token for a role."""
        session = self._sessions.get(role)
        if session:
            session.token = token
            if token.startswith(("Bearer ", "Basic ", "Token ")):
                session.headers["Authorization"] = token
            else:
                session.headers["Authorization"] = f"Bearer {token}"

    def update_csrf(self, role: str, csrf_token: str) -> None:
        """Update CSRF token for a role."""
        session = self._sessions.get(role)
        if session:
            session.csrf_token = csrf_token

    # ── Loading from config ──────────────────────────────────────────────

    def load_from_config(self, config) -> int:
        """Load sessions from AEGIS config.

        Expects config with auth_roles:
            auth_roles:
              - name: admin
                token: "Bearer admin-token"
              - name: user
                token: "Bearer user-token"
                cookies:
                  session: "sess-123"
        """
        loaded = 0
        roles = []

        # Try different config formats
        if hasattr(config, "auth_roles"):
            roles = config.auth_roles or []
        elif isinstance(config, dict):
            roles = config.get("auth_roles", config.get("roles", []))

        for role_cfg in roles:
            if isinstance(role_cfg, dict):
                name = role_cfg.get("name", role_cfg.get("role", ""))
                if not name:
                    continue

                self.create_session(
                    role=name,
                    token=role_cfg.get("token", ""),
                    cookies=role_cfg.get("cookies", {}),
                    headers=role_cfg.get("headers", {}),
                    csrf_token=role_cfg.get("csrf_token", ""),
                )
                loaded += 1

        logger.info(f"Loaded {loaded} auth sessions from config")
        return loaded

    # ── Session acquisition (runtime registration) ───────────────────────

    def extract_session_from_response(self, role: str, response_headers: dict,
                                        response_body: str = "") -> Optional[Session]:
        """Extract session data from a login/registration response.

        Automatically detects:
        - Set-Cookie headers
        - JWT tokens in response body
        - CSRF tokens in response body/headers
        """
        cookies = {}
        token = ""
        csrf = ""

        # Extract cookies from Set-Cookie
        for key, value in response_headers.items():
            if key.lower() == "set-cookie":
                parts = value.split(";")[0]
                if "=" in parts:
                    name, val = parts.split("=", 1)
                    cookies[name.strip()] = val.strip()

        # Try to find JWT in response body
        if response_body:
            jwt_pattern = re.search(r'["\']?(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)["\']?',
                                     response_body)
            if jwt_pattern:
                token = f"Bearer {jwt_pattern.group(1)}"

            # Try JSON response with token field
            try:
                import json
                data = json.loads(response_body)
                for key in ("token", "access_token", "jwt", "auth_token", "session_token"):
                    if key in data:
                        t = str(data[key])
                        if not t.startswith(("Bearer ", "Token ")):
                            t = f"Bearer {t}"
                        token = t
                        break
            except (json.JSONDecodeError, ValueError):
                pass

            # CSRF token
            csrf_pattern = re.search(
                r'(?:csrf_token|_csrf|csrfmiddlewaretoken|__RequestVerificationToken)["\s:=]+["\']?([a-zA-Z0-9_-]{20,})',
                response_body,
            )
            if csrf_pattern:
                csrf = csrf_pattern.group(1)

        if cookies or token:
            session = self.create_session(
                role=role, token=token, cookies=cookies, csrf_token=csrf,
            )
            return session

        return None

    # ── Stats ────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        return {
            "total_sessions": len(self._sessions),
            "roles": [s.to_dict() for s in self._sessions.values()],
            "authenticated_roles": [
                r for r, s in self._sessions.items()
                if s.token or s.cookies
            ],
        }
