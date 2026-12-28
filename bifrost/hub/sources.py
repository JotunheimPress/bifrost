"""Where hub items come from: a folder on this machine, or an `https` address (jp-parent spec-content-hub.md D-15).

    items/<kind>/<id>/<version>.zip     both hold these
    index.json                          an address needs one, made with `python -m bifrost.hub index`

Sources come from a service's settings, never from a page. One that can't be read is a `Problem` beside what the
others hold. Calls are synchronous: from an async server, run them in a thread.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urljoin, urlsplit

from .item import KINDS, MAX_ITEM, NAME, HubError, Item, Manifest, parse, read

INDEX = "index.json"
INDEX_FORMAT = "jp_hub_index"
INDEX_VERSION = 1
MAX_INDEX = 8 * 1024 ** 2
FRESH = 600.0                          # seconds an address's index is used before it is read again
RETRY = 60.0                           # and after it couldn't be read
CONNECT, SILENCE, WHOLE = 10.0, 30.0, 120.0      # seconds: to connect, between two parts, for all of it
REDIRECTS = 3


@dataclass(frozen=True)
class Listed:
    """One version of an item in a source, not yet fetched."""
    source: str
    manifest: Manifest
    size: int
    sha256: str

    @property
    def file(self) -> str:
        return _file(self.manifest)


@dataclass(frozen=True)
class Problem:
    source: str
    detail: str


@dataclass(frozen=True)
class Listing:
    items: Tuple[Listed, ...]
    problems: Tuple[Problem, ...] = ()


def _file(m: Manifest) -> str:
    return f"items/{m.kind}/{m.id}/{m.version}.zip"


def _order(x: Listed) -> tuple:
    return KINDS.index(x.manifest.kind), x.manifest.id, -x.manifest.version


# ---- a folder ----------------------------------------------------------------------------
class Folder:
    """A hub in a folder. What it holds is read from the files themselves; a file is read again when it changes."""

    def __init__(self, name: str, path: Union[Path, str]):
        self.name, self.path = name, Path(path)
        self._seen: Dict[Path, tuple] = {}
        self._lock = threading.Lock()

    def list(self) -> Listing:
        with self._lock:
            found, problems, seen = [], [], {}
            for path in self._files():
                try:
                    st = path.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        raise HubError("unsafe", "it isn't a plain file")
                    key = (st.st_mtime_ns, st.st_size, st.st_ino)
                    old = self._seen.get(path)
                    got = old[1] if old is not None and old[0] == key else self._look(path)
                    seen[path] = (key, got)
                except FileNotFoundError:
                    continue                             # taken away while we looked
                except (OSError, HubError) as exc:
                    got = Problem(self.name, f"{path.relative_to(self.path)}: {getattr(exc, 'strerror', None) or exc}")
                    if isinstance(exc, HubError):
                        seen[path] = (key, got) if stat.S_ISREG(st.st_mode) else (None, got)
                (found if isinstance(got, Listed) else problems).append(got)
            self._seen = seen
        return Listing(tuple(sorted(found, key=_order)), tuple(problems))

    def _files(self) -> List[Path]:
        try:
            if not self.path.is_dir():
                raise HubError("unavailable", f"the folder of {self.name} isn't there")
            next(self.path.iterdir(), None)              # one we may not open says so here
            return sorted(p for p in self.path.glob("items/*/*/*.zip") if not p.name.startswith("."))
        except OSError as exc:
            raise HubError("unavailable", f"the folder of {self.name} can't be read ({exc.strerror})") from None

    def _look(self, path: Path) -> Listed:
        data = _read_file(path)
        m = read(data).manifest
        if path.relative_to(self.path).as_posix() != _file(m):
            raise HubError("bad-content", f"it holds {_file(m)}, so it is in the wrong place")
        return Listed(self.name, m, len(data), hashlib.sha256(data).hexdigest())

    def fetch(self, listed: Listed) -> Item:
        try:
            return _same(listed, _read_file(self.path / listed.file))
        except OSError as exc:
            raise HubError("unavailable", f"{listed.manifest.name} can't be read ({exc.strerror})") from None

    def add(self, data: bytes) -> Listed:
        """Put an item's file in. A version that is there is never replaced (`already-there`)."""
        m = read(data).manifest
        got = Listed(self.name, m, len(data), hashlib.sha256(data).hexdigest())
        if not self.path.is_dir():                       # never made here: it may be a mount that failed
            raise HubError("unavailable", f"the folder of {self.name} isn't there")
        to = self.path / got.file
        tmp = to.parent / f".tmp-{secrets.token_hex(8)}"
        try:
            to.parent.mkdir(parents=True, exist_ok=True)
            try:
                with open(tmp, "xb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.link(tmp, to)                         # fails if there is one, whoever was first
            finally:
                tmp.unlink(missing_ok=True)
        except FileExistsError:
            raise HubError("already-there", f"{m.name} version {m.version} is in {self.name} already") from None
        except OSError as exc:
            raise HubError("unavailable", f"{self.name} can't be written to ({exc.strerror})") from None
        return got


def _read_file(path: Path) -> bytes:
    with open(path, "rb") as f:
        return f.read(MAX_ITEM + 1)                      # `read` refuses one that long


def _same(listed: Listed, data: bytes) -> Item:
    if hashlib.sha256(data).hexdigest() != listed.sha256:
        raise HubError("wrong-content", f"{listed.manifest.name} isn't the file its hub lists")
    item = read(data)
    if item.manifest != listed.manifest:
        raise HubError("wrong-content", f"{listed.manifest.name} isn't what its hub says it is")
    return item


# ---- an address --------------------------------------------------------------------------
class Address:
    """A hub at an `https` address: the address of its index.json, with the items beside it."""

    def __init__(self, name: str, url: str, client: Any = None):
        self.name, self.url = name, _https(url)
        self._client, self._lock = client, threading.Lock()
        self._listing: Optional[Listing] = None
        self._until = 0.0

    def list(self) -> Listing:
        with self._lock:
            now = time.monotonic()
            if self._listing is not None and now < self._until:
                return self._listing
            try:
                self._listing = self._index(self._get(self.url, MAX_INDEX))
                self._until = now + FRESH
            except HubError as exc:
                # What it held before is still good to show. Say so, and don't ask at every page.
                old = self._listing.items if self._listing is not None else ()
                self._listing = Listing(old, (Problem(self.name, exc.detail),))
                self._until = now + RETRY
            return self._listing

    def _index(self, data: bytes) -> Listing:
        d = parse(data, INDEX, "bad-source")
        v = d.get("format_version")
        if d.get("format") != INDEX_FORMAT or type(v) is not int or v < 1 or not isinstance(d.get("items"), list):
            raise HubError("bad-source", f"{self.name} isn't a content hub")
        if v > INDEX_VERSION:
            raise HubError("newer-format", f"{self.name} needs a newer app (index format {v})")
        found, problems = {}, []
        for x in d["items"]:
            try:
                m = Manifest.from_dict(x)
                size, sha = x.get("size"), x.get("sha256")
                if (type(size) is not int or not 0 < size <= MAX_ITEM or not isinstance(sha, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", sha) or x.get("file") != _file(m)):
                    raise HubError("bad-source", "its file, size or sha256 isn't right")
                if _file(m) in found:
                    raise HubError("bad-source", "it is listed twice")
                found[_file(m)] = Listed(self.name, m, size, sha)
            except HubError as exc:
                name = x.get("name") if isinstance(x, dict) else None
                problems.append(Problem(self.name, f"{name[:NAME] if isinstance(name, str) else 'an item'}: {exc.detail}"))
        return Listing(tuple(sorted(found.values(), key=_order)), tuple(problems))

    def fetch(self, listed: Listed) -> Item:
        return _same(listed, self._get(urljoin(self.url, listed.file), listed.size))

    def _get(self, url: str, most: int) -> bytes:
        import httpx
        client = self._client or httpx.Client(timeout=httpx.Timeout(SILENCE, connect=CONNECT))
        stop = time.monotonic() + WHOLE
        try:
            for _ in range(REDIRECTS + 1):
                with client.stream("GET", url, follow_redirects=False,
                                   headers={"User-Agent": "bifrost-hub", "Accept-Encoding": "identity"}) as r:
                    if r.is_redirect:
                        url = _https(urljoin(url, r.headers.get("location", "")))
                        continue
                    if r.status_code != 200:
                        raise HubError("unavailable", f"{self.name} answered {r.status_code}")
                    out = bytearray()
                    for part in r.iter_bytes():
                        out += part
                        if len(out) > most:
                            raise HubError("too-large", f"{self.name} sent more than it should")
                        if time.monotonic() > stop:
                            raise HubError("unavailable", f"{self.name} is too slow")
                    return bytes(out)
            raise HubError("unavailable", f"{self.name} keeps sending us elsewhere")
        except (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError) as exc:
            raise HubError("unavailable", f"{self.name} can't be reached ({type(exc).__name__})") from None
        finally:
            if self._client is None:
                client.close()


def _https(url: Any) -> str:
    try:
        u = urlsplit(url) if isinstance(url, str) else None
        good = u is not None and u.scheme == "https" and u.hostname and not u.username and not u.password
        good and u.port                                  # a port that isn't one raises
    except ValueError:
        good = False
    if not good:
        raise HubError("bad-source", "a hub's address starts with https:// and has no password in it")
    return url


# ---- all of them -------------------------------------------------------------------------
Source = Union[Folder, Address]


def sources_from(text: Optional[str]) -> List[Source]:
    """The sources in a setting such as `[{"name": "Halo", "path": "/hub"}, {"name": "Public", "url": "https://…"}]`.
    None for an empty one; a mistake in it is a HubError (`bad-source`), so a service can refuse to start."""
    if not (text or "").strip():
        return []
    try:
        d = json.loads(text)
    except ValueError:
        raise HubError("bad-source", "HUB_SOURCES isn't JSON") from None
    if not isinstance(d, list):
        raise HubError("bad-source", "HUB_SOURCES isn't a list")
    out: List[Source] = []
    for x in d:
        name = x.get("name") if isinstance(x, dict) else None
        if not isinstance(name, str) or not name.strip() or len(name) > NAME or name in {s.name for s in out}:
            raise HubError("bad-source", "each hub in HUB_SOURCES needs a name of its own")
        path, url = x.get("path"), x.get("url")
        if (path is None) == (url is None):
            raise HubError("bad-source", f"{name} needs a path or a url, and not both")
        if path is not None and (not isinstance(path, str) or not os.path.isabs(path)):
            raise HubError("bad-source", f"the path of {name} has to be a whole one")
        out.append(Folder(name, path) if url is None else Address(name, url))
    return out


class Hub:
    """Every source together. An item is known by its source, kind and id: two hubs can hold the same one."""

    def __init__(self, sources: Sequence[Source]):
        self.sources = list(sources)

    def list(self, every: bool = False) -> Listing:
        """The newest version of each item in each source, or with `every` all of them."""
        items: List[Listed] = []
        problems: List[Problem] = []
        for s in self.sources:
            try:
                got = s.list()
            except HubError as exc:
                problems.append(Problem(s.name, exc.detail))
                continue
            seen = set()
            for x in got.items:                          # newest first
                if every or (x.manifest.kind, x.manifest.id) not in seen:
                    items.append(x)
                seen.add((x.manifest.kind, x.manifest.id))
            problems += got.problems
        return Listing(tuple(items), tuple(problems))

    def find(self, kind: str, id: str, version: Optional[int] = None, source: Optional[str] = None) -> Listed:
        """Without a version the newest; without a source the first that has it."""
        for x in self.list(every=True).items:
            m = x.manifest
            if (m.kind, m.id) == (kind, id) and version in (None, m.version) and source in (None, x.source):
                return x
        raise HubError("not-found", "no hub here has that item")

    def get(self, kind: str, id: str, version: Optional[int] = None, source: Optional[str] = None) -> Item:
        x = self.find(kind, id, version, source)
        return next(s for s in self.sources if s.name == x.source).fetch(x)


# ---- an index ----------------------------------------------------------------------------
def make_index(folder: Union[Path, str], name: str, public: bool = False) -> Dict[str, Any]:
    """The index of a folder, for putting it at an address. Refused while any file in it is wrong, or, for a public
    hub, while it holds a fan work (D-19)."""
    got = Folder(name, folder).list()
    if got.problems:
        raise HubError("bad-content", got.problems[0].detail)
    if public:
        for x in got.items:
            if x.manifest.basis == "fan work":
                raise HubError("not-public", f"{x.file} ({x.manifest.name}) is a fan work, which a public hub can't hold")
    return {"format": INDEX_FORMAT, "format_version": INDEX_VERSION, "name": name, "public": public,
            "items": [{**x.manifest.to_dict(), "file": x.file, "size": x.size, "sha256": x.sha256} for x in got.items]}
