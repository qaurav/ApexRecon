from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from ..config import Settings
from ..http import HttpClient
from ..models import ModuleResult


class ReconModule(ABC):
    """Plugin interface: every module takes a domain and returns findings plus non-fatal errors."""
    name: ClassVar[str]

    @abstractmethod
    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult: ...
