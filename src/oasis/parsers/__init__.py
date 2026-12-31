"""L3 Parser package: register and discover document parsers.

Import all parser modules so they self-register with the registry.
"""

from __future__ import annotations

from .base import Locator, ParseResult, Parser, ParserError, register, get, list_parsers, _PARSERS

__all__ = ["Locator", "ParseResult", "Parser", "ParserError", "register", "get", "list_parsers", "_PARSERS"]

# Parser discovery: import all parser modules so they self-register.
import importlib
import pkgutil

for _mod in pkgutil.iter_modules(__path__):  # type: ignore[attr-defined]
    if _mod.name != "base":
        importlib.import_module(f"{__name__}.{_mod.name}")