"""Compatibility facade for `aegis/core/reasoning/hypothesis_generator.py`.

Role: Compatibility Facade.
This module preserves the legacy import path while the runtime moves to `aegis.engine.reason.hypothesis_generator`.
"""

from importlib import import_module as _import_module
import sys as _sys

_module = _import_module("aegis.engine.reason.hypothesis_generator")
_sys.modules[__name__] = _module
globals().update({name: value for name, value in vars(_module).items() if not name.startswith("__")})
__all__ = getattr(_module, "__all__", [name for name in vars(_module) if not name.startswith("__")])
