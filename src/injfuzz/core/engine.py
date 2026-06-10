"""The interface every injection engine implements.

Adding a new injection type (NoSQLi, XPath, LDAP, SSTI) means writing a new
subclass and registering it in registry.py. Nothing else in core/ or cli.py
needs to change.
"""

from abc import ABC, abstractmethod
from typing import List

from injfuzz.core.models import GenRequest, GenResult


class InjectionEngine(ABC):
    #: short name used as the CLI subcommand, e.g. "sqli"
    name: str = ""
    #: one-line help string for the subcommand
    help: str = ""

    @abstractmethod
    def list_dbs(self) -> List[str]:
        """Supported backend/technology identifiers (for SQLi: DBMS names)."""

    @abstractmethod
    def list_contexts(self) -> List[str]:
        """Supported injection contexts."""

    @abstractmethod
    def list_techniques(self) -> List[str]:
        """Supported techniques."""

    @abstractmethod
    def generate(self, request: GenRequest) -> GenResult:
        """Produce the (unencoded) payloads and coverage metadata for a request."""
