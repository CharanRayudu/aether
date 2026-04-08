"""Compatibility facade for `aegis/notifications/__init__.py`.

Role: Compatibility Facade.
This module preserves the legacy import path while the runtime moves to `aegis.adapters.notifications`.
"""

from importlib import import_module as _import_module
import sys as _sys

_module = _import_module("aegis.adapters.notifications")
globals().update({name: value for name, value in vars(_module).items() if not name.startswith("__")})
__all__ = getattr(_module, "__all__", [name for name in vars(_module) if not name.startswith("__")])
