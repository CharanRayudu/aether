"""Compatibility facade — runtime lives in aegis.engine.validate.secondary_validator."""
from importlib import import_module as _im
import sys as _sys
_m = _im("aegis.engine.validate.secondary_validator")
_sys.modules[__name__] = _m
globals().update({k: v for k, v in vars(_m).items() if not k.startswith("__")})
__all__ = getattr(_m, "__all__", [k for k in vars(_m) if not k.startswith("__")])
