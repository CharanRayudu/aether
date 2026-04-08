"""Compatibility facade for `aegis/observe/state_explorer.py`.

Role: Compatibility Facade.
This module preserves the legacy import path while the runtime moves to `aegis.engine.observe.state_explorer`.
"""

from importlib import import_module as _import_module
import sys as _sys

_module = _import_module("aegis.engine.observe.state_explorer")
_sys.modules[__name__] = _module
globals().update({name: value for name, value in vars(_module).items() if not name.startswith("__")})
__all__ = getattr(_module, "__all__", [name for name in vars(_module) if not name.startswith("__")])
