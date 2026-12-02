"""Pydantic v2 models for every third-party API response.

Incoming JSON is validated before use, so a changed or malformed response becomes a clear
"unexpected response format" source failure instead of a crash or silently wrong data.
Models are lenient (unknown fields ignored, null treated as empty) so harmless API changes do not break scans.
"""
from __future__ import annotations

from typing import Annotated, Any

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field


def _s(v: Any) -> Any:
    return "" if v is None else (str(v) if isinstance(v, (int, float)) else v)


def _l(v: Any) -> Any:
    return [] if v is None else v


def _d(v: Any) -> Any:
    return {} if v is None else v


Str = Annotated[str, BeforeValidator(_s)]
StrList = Annotated[list[str], BeforeValidator(_l)]
IntList = Annotated[list[int], BeforeValidator(_l)]


_LIST = BeforeValidator(_l)      # null -> []
_OBJ = BeforeValidator(_d)       # null -> {}


class M(BaseModel):
    model_config = ConfigDict(extra="ignore")


# ---- certificate transparency, passive DNS, scan databases
class CrtRow(M):
    name_value: Str = ""
    not_before: Str = ""


class CertspotterRow(M):
    dns_names: StrList = Field(default_factory=list)
    not_before: Str = ""


class UrlscanPage(M):
    domain: Str = ""


class UrlscanResult(M):
    page: Annotated[UrlscanPage, _OBJ] = Field(default_factory=UrlscanPage)


class UrlscanResp(M):
    results: Annotated[list[UrlscanResult], _LIST] = Field(default_factory=list)


class OtxRec(M):
    hostname: Str = ""
    address: Str = ""
    record_type: Str = ""


class OtxResp(M):
    passive_dns: Annotated[list[OtxRec], _LIST] = Field(default_factory=list)


class VtItem(M):
    id: Str = ""


class VtLinks(M):
    next: str | None = None


class VtResp(M):
    data: Annotated[list[VtItem], _LIST] = Field(default_factory=list)
    links: Annotated[VtLinks, _OBJ] = Field(default_factory=VtLinks)


# ---- registration and IP context
class RdapIP(M):
    name: Str = ""
    startAddress: Str = ""
    endAddress: Str = ""
    country: Str = ""


class RdapEvent(M):
    eventAction: Str = ""
    eventDate: Str = ""


class RdapEntity(M):
    roles: StrList = Field(default_factory=list)
    vcardArray: Any = None


class RdapNS(M):
    ldhName: Str = ""


class RdapDomain(M):
    ldhName: Str = ""
    status: StrList = Field(default_factory=list)
    events: Annotated[list[RdapEvent], _LIST] = Field(default_factory=list)
    entities: Annotated[list[RdapEntity], _LIST] = Field(default_factory=list)
    nameservers: Annotated[list[RdapNS], _LIST] = Field(default_factory=list)


class InternetDB(M):
    ports: IntList = Field(default_factory=list)
    hostnames: StrList = Field(default_factory=list)


class ShodanBanner(M):
    port: int = 0
    product: Str = ""
    version: Str = ""


class ShodanHost(M):
    ports: IntList = Field(default_factory=list)
    hostnames: StrList = Field(default_factory=list)
    data: Annotated[list[ShodanBanner], _LIST] = Field(default_factory=list)


class CensysSoftware(M):
    product: Str = ""
    version: Str = ""


class CensysService(M):
    port: int = 0
    protocol: Str = ""
    transport_protocol: Str = ""
    software: Annotated[list[CensysSoftware], _LIST] = Field(default_factory=list)


class CensysReverseDns(M):
    names: StrList = Field(default_factory=list)


class CensysDns(M):
    names: StrList = Field(default_factory=list)
    reverse_dns: Annotated[CensysReverseDns, _OBJ] = Field(default_factory=CensysReverseDns)


class CensysAS(M):
    asn: Str = ""
    name: Str = ""


class CensysResource(M):
    services: Annotated[list[CensysService], _LIST] = Field(default_factory=list)
    dns: Annotated[CensysDns, _OBJ] = Field(default_factory=CensysDns)
    autonomous_system: Annotated[CensysAS, _OBJ] = Field(default_factory=CensysAS)


class CensysResult(M):
    resource: Annotated[CensysResource, _OBJ] = Field(default_factory=CensysResource)


class CensysHost(M):
    result: Annotated[CensysResult, _OBJ] = Field(default_factory=CensysResult)


# ---- code search, breach and email intelligence
class GhOwner(M):
    login: Str = ""


class GhRepo(M):
    full_name: Str = ""
    owner: Annotated[GhOwner, _OBJ] = Field(default_factory=GhOwner)


class GhMatch(M):
    fragment: Str = ""


class GhItem(M):
    html_url: Str = ""
    path: Str = ""
    repository: Annotated[GhRepo, _OBJ] = Field(default_factory=GhRepo)
    text_matches: Annotated[list[GhMatch], _LIST] = Field(default_factory=list)


class GhRepoHit(M):
    html_url: Str = ""
    full_name: Str = ""
    owner: Annotated[GhOwner, _OBJ] = Field(default_factory=GhOwner)


class GhRepoResp(M):
    items: Annotated[list[GhRepoHit], _LIST] = Field(default_factory=list)


class GhResp(M):
    items: Annotated[list[GhItem], _LIST] = Field(default_factory=list)


class HunterData(M):
    pattern: str | None = None


class HunterMeta(M):
    results: int | None = None


class HunterResp(M):
    data: Annotated[HunterData, _OBJ] = Field(default_factory=HunterData)
    meta: Annotated[HunterMeta, _OBJ] = Field(default_factory=HunterMeta)


# ---- search APIs
class SerperHit(M):
    link: Str = ""
    title: Str = ""


class SerperResp(M):
    organic: Annotated[list[SerperHit], _LIST] = Field(default_factory=list)


# ---- LLM providers
class OllamaMsg(M):
    content: Str = ""


class OllamaResp(M):
    message: Annotated[OllamaMsg, _OBJ] = Field(default_factory=OllamaMsg)


class GemPart(M):
    text: Str = ""


class GemContent(M):
    parts: Annotated[list[GemPart], _LIST] = Field(default_factory=list)


class GemCandidate(M):
    content: Annotated[GemContent, _OBJ] = Field(default_factory=GemContent)


class GemResp(M):
    candidates: Annotated[list[GemCandidate], _LIST] = Field(default_factory=list)


CdxRows = list[list[str]]
