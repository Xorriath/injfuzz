"""Maps an engine name (CLI subcommand) to its InjectionEngine instance.

Register future engines (nosqli, xpath, ldap, ssti) here once they exist.
"""

from typing import Dict, List

from injfuzz.core.engine import InjectionEngine
from injfuzz.engines.sqli.engine import SqliEngine


def _build_registry() -> Dict[str, InjectionEngine]:
    engines = [SqliEngine()]
    return {engine.name: engine for engine in engines}


_REGISTRY = _build_registry()


def engine_names() -> List[str]:
    return list(_REGISTRY.keys())


def get_engine(name: str) -> InjectionEngine:
    return _REGISTRY[name]


def has_engine(name: str) -> bool:
    return name in _REGISTRY
