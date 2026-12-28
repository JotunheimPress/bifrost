"""One item of a content hub as a file: written, read back, or refused (`jp_hub_item` version 1).

    manifest.json   what it is (`Manifest`)
    item.json       the content: a JSON object whose shape is the service's that owns the kind
    portrait.png    or portrait.jpg, optional

`read` treats the file as untrusted. It decides from the zip's headers what is worth unpacking, takes only the
names above, and answers a `HubError` whose `code` says why it was refused. It checks the parts of the content
that hubs rely on: who a secret names, what a pack lists, what never leaves its author. The service that adds an
item still checks its own model.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import secrets
import stat
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

FORMAT = "jp_hub_item"
FORMAT_VERSION = 1
KINDS = ("setting", "era", "character", "style", "pack")
BASES = ("original", "fan work", "licensed")
RATINGS = ("everyone", "teen", "mature")

MAX_FILES = 8
MAX_FILE = 16 * 1024 ** 2
MAX_ITEM = 32 * 1024 ** 2             # the zip as sent, and what it unpacks to
MAX_MANIFEST = 1024 ** 2
MAX_RATIO = 400                       # uncompressed / compressed, for a file over 1 MiB
MAX_LISTED = 200                      # a pack's items, an era's characters
MAX_SUGGESTS = 20
MAX_VERSION = 1_000_000
NAME, ABOUT, WHY, LICENCE = 80, 600, 200, 80

PICTURES = {"portrait.png": b"\x89PNG\r\n\x1a\n", "portrait.jpg": b"\xff\xd8\xff"}
# What belongs to the author's own project, or has a place of its own in the file.
NEVER = {"setting": ("id", "project_id", "seed_id", "cast", "builds_on", "extra", "timeline"),
         "era": ("id", "project_id", "seed_id", "cast", "builds_on", "extra"),
         "character": ("id", "project_id", "image"), "style": (), "pack": ()}
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*-[0-9a-f]{8}")
ID_MAX = 64
_DAY = (1980, 1, 1, 0, 0, 0)          # the same item is the same bytes


class HubError(Exception):
    """`code`: not-an-item, too-large, unsafe, newer-format, unknown-kind, bad-manifest, bad-content or
    wrong-content (the content isn't what the manifest says); from a source, also bad-source, unavailable, not-found,
    already-there and not-public."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class Suggestion:
    """An item that goes well with this one. Never needed."""
    kind: str
    id: str
    name: str = ""
    why: str = ""


@dataclass(frozen=True)
class Person:
    """A character an era or setting was written with, by hub id."""
    id: str
    name: str = ""
    in_cast: bool = True


@dataclass(frozen=True)
class Manifest:
    kind: str
    id: str
    version: int
    name: str
    by: str
    basis: str
    rating: str
    licence: str = ""                 # in words, if its author names one
    about: str = ""
    notes: str = ""
    published_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    suggests: Tuple[Suggestion, ...] = ()
    characters: Tuple[Person, ...] = ()
    content: str = ""                 # content_hash of item.json; `write` fills it in

    def to_dict(self) -> Dict[str, Any]:
        d = {"format": FORMAT, "format_version": FORMAT_VERSION, **{k: getattr(self, k) for k in _TEXTS_FIRST}}
        d["suggests"] = [{"kind": s.kind, "id": s.id, "name": s.name, "why": s.why} for s in self.suggests]
        d["characters"] = [{"id": p.id, "name": p.name, "in_cast": p.in_cast} for p in self.characters]
        d["content"] = self.content
        return d

    @classmethod
    def from_dict(cls, d: Any) -> "Manifest":
        """Checked: a HubError names what is wrong. Fields this version doesn't know are left out."""
        if not isinstance(d, dict) or d.get("format") != FORMAT:
            raise HubError("not-an-item", "this isn't a content hub item")
        v = d.get("format_version")
        if type(v) is not int or v < 1:
            raise _bad("format_version")
        if v > FORMAT_VERSION:
            raise HubError("newer-format", f"it was made by a newer app (format {v}; this one reads {FORMAT_VERSION})")
        if d.get("kind") not in KINDS:
            raise HubError("unknown-kind", "it isn't a kind of item this app knows")
        version = d.get("version")
        if type(version) is not int or not 1 <= version <= MAX_VERSION:
            raise _bad("version")
        for key, allowed in (("basis", BASES), ("rating", RATINGS)):
            if d.get(key) not in allowed:
                raise _bad(key, "one of " + ", ".join(allowed))
        when = _text(d, "published_at", 40, required=True)
        try:
            if datetime.fromisoformat(when).tzinfo is None:
                raise ValueError
        except ValueError:
            raise _bad("published_at", "a date and time with its zone") from None
        content = d.get("content")
        if not isinstance(content, str) or not re.fullmatch(r"[0-9a-f]{64}", content):
            raise _bad("content")
        suggests = tuple(Suggestion(_kind(s, "suggests"), _id(s, "suggests"), _text(s, "name", NAME),
                                    _text(s, "why", WHY)) for s in _list(d, "suggests", MAX_SUGGESTS))
        people = tuple(Person(_id(p, "characters"), _text(p, "name", NAME), p.get("in_cast", True) is True)
                       for p in _list(d, "characters", MAX_LISTED))
        if len({p.id for p in people}) != len(people):
            raise _bad("characters", "the same character twice")
        if people and d["kind"] not in ("setting", "era"):
            raise _bad("characters", "only a setting or an era lists characters")
        return cls(kind=d["kind"], id=_id(d, "id"), version=version, name=_text(d, "name", NAME, required=True),
                   by=_text(d, "by", NAME, required=True), basis=d["basis"],
                   licence=_text(d, "licence", LICENCE), rating=d["rating"],
                   about=_text(d, "about", ABOUT, lines=True), notes=_text(d, "notes", ABOUT, lines=True),
                   published_at=when, suggests=suggests, characters=people, content=content)


_TEXTS_FIRST = ("kind", "id", "version", "name", "about", "by", "basis", "licence", "rating", "published_at", "notes")


@dataclass(frozen=True)
class Item:
    manifest: Manifest
    content: Dict[str, Any]
    picture: Optional[bytes] = None    # PNG or JPEG


# ---- ids and hashes ----------------------------------------------------------------------
def mint(name: str) -> str:
    """A new permanent id: the name, readable, and 8 random hex digits."""
    plain = unicodedata.normalize("NFKD", str(name)).encode("ascii", "ignore").decode().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:ID_MAX - 9].strip("-") or "item"
    return f"{slug}-{secrets.token_hex(4)}"


def content_hash(content: Dict[str, Any]) -> str:
    """The same for the same content, whatever order its fields are in."""
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# ---- writing -----------------------------------------------------------------------------
def write(item: Item) -> bytes:
    """The item as a file. It is read back first, so what can't be read is never handed out."""
    try:
        manifest = replace(item.manifest, content=content_hash(item.content))
        files = [("manifest.json", _json(manifest.to_dict())), ("item.json", _json(item.content))]
    except (TypeError, ValueError, RecursionError) as exc:
        raise HubError("bad-content", f"it can't be written as JSON ({exc})") from None
    if item.picture is not None:
        name = next((n for n, magic in PICTURES.items() if item.picture.startswith(magic)), None)
        if name is None:
            raise HubError("bad-content", "the picture isn't a PNG or JPEG")
        files.append((name, item.picture))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in files:
            info = zipfile.ZipInfo(name, _DAY)
            info.external_attr = 0o644 << 16
            # Text that repeats itself can pack tighter than `read` allows, and a picture is packed already.
            tight = name in PICTURES or len(data) > 1024 ** 2 and len(zlib.compress(data, 6)) * MAX_RATIO <= len(data)
            info.compress_type = zipfile.ZIP_STORED if tight else zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    data = out.getvalue()
    read(data)
    return data


def _json(d: Dict[str, Any]) -> bytes:
    return json.dumps(d, ensure_ascii=False, indent=1, allow_nan=False).encode("utf-8", "surrogatepass")


# ---- reading -----------------------------------------------------------------------------
def read(data: bytes) -> Item:
    """The item in a file, checked, or a HubError. Writes nothing."""
    if len(data) > MAX_ITEM:
        raise HubError("too-large", "the file is too large")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return _read(zf)
    except HubError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, NotImplementedError, ValueError,
            IndexError) as exc:
        raise HubError("not-an-item", f"it can't be read ({exc})") from None


def _read(zf: zipfile.ZipFile) -> Item:
    infos = zf.infolist()
    if len(infos) > MAX_FILES:
        raise HubError("too-large", "too many files in it")
    total = 0
    for i in infos:
        if stat.S_ISLNK(i.external_attr >> 16):
            raise HubError("unsafe", "links aren't allowed in an item")
        if i.filename not in ("manifest.json", "item.json", *PICTURES):
            raise HubError("unsafe", f"{i.filename[:80]!r} doesn't belong in an item")
        if i.file_size > (MAX_MANIFEST if i.filename == "manifest.json" else MAX_FILE):
            raise HubError("too-large", f"{i.filename} is too large")
        if i.file_size > 1024 ** 2 and i.file_size > MAX_RATIO * max(i.compress_size, 1):
            raise HubError("unsafe", f"{i.filename} is compressed too tightly to be safe")
        total += i.file_size
    names = [i.filename for i in infos]
    if total > MAX_ITEM:
        raise HubError("too-large", "it unpacks to too much")
    if len(set(names)) != len(names) or len(set(names) & set(PICTURES)) > 1:
        raise HubError("unsafe", "it holds the same file twice")
    if "manifest.json" not in names:
        raise HubError("not-an-item", "this isn't a content hub item (no manifest.json)")
    manifest = Manifest.from_dict(_doc(zf, "manifest.json", "bad-manifest"))
    if "item.json" not in names:
        raise HubError("bad-content", "item.json is missing")
    content = _doc(zf, "item.json", "bad-content")
    if content_hash(content) != manifest.content:
        raise HubError("wrong-content", "its content isn't what its manifest says")
    _check(manifest, content)
    picture = None
    for name, magic in PICTURES.items():
        if name in names:
            picture = zf.read(name)
            if not picture.startswith(magic):
                raise HubError("bad-content", f"{name} isn't the picture it says")
    return Item(manifest, content, picture)


def _doc(zf: zipfile.ZipFile, name: str, code: str) -> Dict[str, Any]:
    return parse(zf.read(name), name, code)


def parse(data: bytes, name: str, code: str) -> Dict[str, Any]:
    """An untrusted JSON object, or a HubError with `code`."""
    def no(what):
        raise ValueError(f"{what} isn't JSON")
    try:
        d = json.loads(data.decode("utf-8"), parse_constant=no)
        if not isinstance(d, dict):
            raise ValueError("it isn't an object")
        for text in _strings(d):
            if any(c == "\0" or "\ud800" <= c <= "\udfff" for c in text):
                raise ValueError("it holds characters that aren't text")   # a database would refuse them later
        content_hash(d)                                                    # 1e999 reads as infinity
    except (ValueError, RecursionError) as exc:
        raise HubError(code, f"{name} can't be read ({exc})") from None
    return d


def _strings(v: Any) -> Iterator[str]:
    todo = [v]
    while todo:
        x = todo.pop()
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            todo += [*x.keys(), *x.values()]
        elif isinstance(x, list):
            todo += x


def _check(m: Manifest, content: Dict[str, Any]) -> None:
    """What every hub relies on, whoever made the file."""
    if left := [k for k in NEVER[m.kind] if k in content]:
        raise HubError("bad-content", f"{left[0]} doesn't belong in a {m.kind}")
    if m.kind in ("setting", "era"):
        listed = {p.id for p in m.characters}
        for key in ("lore", "timeline"):
            entries = content.get(key, [])
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise HubError("bad-content", f"{key} isn't a list of entries")
            seen = set()
            for e in entries:
                eid, access = e.get("id"), e.get("access", [])
                if not isinstance(eid, str) or not eid or eid in seen:
                    raise HubError("bad-content", f"a {key} entry has no id of its own")
                seen.add(eid)
                if not isinstance(access, list) or not all(isinstance(a, str) and a in listed for a in access):
                    raise HubError("bad-content", f"a {key} entry is known to someone the manifest doesn't list")
    elif m.kind == "pack":
        items = content.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_LISTED:
            raise HubError("bad-content", f"a pack lists 1 to {MAX_LISTED} items")
        seen = set()
        for i in items:
            version = i.get("version") if isinstance(i, dict) else None
            if (type(version) is not int or not 1 <= version <= MAX_VERSION or not _is_id(i.get("id"))
                    or i.get("kind") not in KINDS[:-1] or type(i.get("ticked", True)) is not bool or i["id"] in seen):
                raise HubError("bad-content", "a pack's list names something that isn't an item, or one twice")
            seen.add(i["id"])


# ---- a manifest's fields -----------------------------------------------------------------
def _bad(key: str, want: str = "") -> HubError:
    return HubError("bad-manifest", f"its manifest's {key} isn't right" + (f" ({want})" if want else ""))


def _is_id(v: Any) -> bool:
    return isinstance(v, str) and len(v) <= ID_MAX and ID.fullmatch(v) is not None


def _id(d: Dict[str, Any], where: str) -> str:
    if not _is_id(d.get("id")):
        raise _bad(where, "an id is a name and 8 hex digits, such as saltmarch-90be11d4")
    return d["id"]


def _kind(d: Dict[str, Any], where: str) -> str:
    if d.get("kind") not in KINDS:
        raise _bad(where, "a kind of item")
    return d["kind"]


def _list(d: Dict[str, Any], key: str, most: int) -> List[Dict[str, Any]]:
    v = d.get(key, [])
    if not isinstance(v, list) or len(v) > most or not all(isinstance(x, dict) for x in v):
        raise _bad(key, f"a list of at most {most}")
    return v


def _text(d: Dict[str, Any], key: str, most: int, required: bool = False, lines: bool = False) -> str:
    v = d.get(key, "")
    if not isinstance(v, str) or len(v) > most or (required and not v.strip()):
        raise _bad(key, f"text of at most {most} characters")
    if any(unicodedata.category(c) == "Cc" and not (lines and c == "\n") for c in v):
        raise _bad(key, "no control characters" if lines else "one line")
    return v
