"""Engine runtime primitives.

Role: Core Runtime.
Native request/session components that sit on the primary execution path.
"""

from aegis.engine.runtime.http_engine import HTTPEngine, HTTPRequest, HTTPResponse
from aegis.engine.runtime.session_manager import Session, SessionManager

__all__ = ["HTTPEngine", "HTTPRequest", "HTTPResponse", "Session", "SessionManager"]
