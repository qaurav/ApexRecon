"""Document metadata extraction from in-memory bytes (no files written to disk)."""
from __future__ import annotations

import io
import re
import zipfile

_WIN_PATH = re.compile(r'[A-Za-z]:\\[^\s"<>|*?]{3,}')
_NIX_PATH = re.compile(r"/(?:Users|home)/[^\s\"<>|*?]{2,}")
_UNC_PATH = re.compile(r'\\\\[A-Za-z0-9_.$-]+\\[^\s"<>|*?]{2,}')   # \\server\share or \\printserver\printer
_PATH_USER = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/|/home/)([^\\/\s]+)", re.I)
_XML_FIELDS = {
    "author": r"<dc:creator>(.*?)</dc:creator>",
    "last_modified_by": r"<cp:lastModifiedBy>(.*?)</cp:lastModifiedBy>",
    "created": r"<dcterms:created[^>]*>(.*?)</dcterms:created>",
    "modified": r"<dcterms:modified[^>]*>(.*?)</dcterms:modified>",
    "software": r"<Application>(.*?)</Application>",
    "software_version": r"<AppVersion>(.*?)</AppVersion>",
    "company": r"<Company>(.*?)</Company>",
}
_MAX_XML = 1_000_000      # refuse oversized zip members (zip-bomb guard)


def _clip(v: object) -> str:
    return "".join(c for c in str(v) if c.isprintable()).strip()[:200]


def _pdf(data: bytes) -> dict[str, str]:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        return {}
    meta: dict[str, object] = dict(reader.metadata or {})
    keys = {"/Author": "author", "/Creator": "software", "/Producer": "producer",
            "/CreationDate": "created", "/ModDate": "modified", "/Title": "title"}
    return {out: _clip(meta[k]) for k, out in keys.items() if meta.get(k)}


def _ooxml(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for member in ("docProps/core.xml", "docProps/app.xml"):
            try:
                info = z.getinfo(member)
            except KeyError:
                continue
            if info.file_size > _MAX_XML:
                continue
            xml = z.read(member).decode("utf-8", "replace")
            for field, rx in _XML_FIELDS.items():
                m = re.search(rx, xml, re.S)
                if m and m.group(1).strip():
                    out[field] = _clip(m.group(1))
    return out


def extract_metadata(ext: str, data: bytes) -> dict[str, str]:
    """Return author/software/path style metadata. Any parse failure returns an empty dict."""
    try:
        meta: dict[str, str] = _pdf(data) if ext == "pdf" else _ooxml(data) if ext in ("docx", "xlsx") else {}
    except Exception:
        return {}
    values = list(meta.values())
    paths = {p for v in values for p in _WIN_PATH.findall(v) + _NIX_PATH.findall(v)}
    unc = {p for v in values for p in _UNC_PATH.findall(v)}
    users = {u for p in paths for u in _PATH_USER.findall(p) if u.lower() not in ("public", "default", "shared")}
    if paths:
        meta["paths"] = "; ".join(sorted(paths))[:300]
    if unc:
        meta["unc_paths"] = "; ".join(sorted(unc))[:300]      # internal servers, shares and printers
    if users:
        meta["path_users"] = "; ".join(sorted(users))[:200]   # OS account names leaked in file paths
    return meta
