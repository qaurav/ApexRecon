from .base import ReconModule
from .docs import DocsModule
from .dorks import DorksModule
from .identity import IdentityModule
from .infra import InfraModule
from .web import WebModule

REGISTRY: dict[str, type[ReconModule]] = {
    m.name: m for m in (InfraModule, WebModule, DocsModule, IdentityModule, DorksModule)
}
