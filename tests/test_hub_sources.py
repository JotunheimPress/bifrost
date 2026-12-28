import datetime
import hashlib
import json
import os
import ssl
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from bifrost.hub import Address, Folder, Hub, HubError, Item, make_index, read, sources_from, write
from bifrost.hub import sources as mod
from bifrost.hub.__main__ import main
from tests.test_hub_item import CONTENT, PNG, manifest


def item(kind="era", picture=None, **kw):
    return write(Item(manifest(kind, **kw), CONTENT[kind], picture))


def refused(fn, *a, **kw):
    with pytest.raises(HubError) as e:
        fn(*a, **kw)
    return e.value


@pytest.fixture
def folder(tmp_path):
    f = Folder("Halo", tmp_path / "hub")
    f.path.mkdir()
    return f


def names(listing):
    return [(x.source, x.manifest.kind, x.manifest.version) for x in listing.items]


# ---- a folder ----
def test_what_is_put_in_is_listed_and_fetched(folder):
    assert folder.list() == mod.Listing(())
    for data in (item(version=1), item(version=2), item(version=10), item("style", PNG)):
        folder.add(data)
    assert names(folder.list()) == [("Halo", "era", 10), ("Halo", "era", 2), ("Halo", "era", 1), ("Halo", "style", 2)]
    hub = Hub([folder])
    assert names(hub.list()) == [("Halo", "era", 10), ("Halo", "style", 2)] and len(hub.list(every=True).items) == 4
    era = "a-era-3fa9c210"
    assert hub.get("era", era).manifest.version == 10 and hub.get("era", era, 1) == read(item(version=1))
    for bad in (("era", era, 3), ("style", era), ("era", "x"), ("era", era, None, "Elsewhere")):
        assert refused(hub.get, *bad).code == "not-found"
    assert not [p for p in folder.path.rglob("*") if p.name.startswith(".")]          # nothing left behind


def test_a_version_never_changes(folder):
    first = folder.add(item(name="First"))
    assert refused(folder.add, item(name="Second")).code == "already-there"
    assert Hub([folder]).get("era", first.manifest.id).manifest.name == "First"


def test_two_writers_of_one_version(folder):
    results, gate = [], threading.Barrier(8)

    def put(n):
        data = item(name=f"Writer {n}")
        gate.wait()
        try:
            folder.add(data)
            results.append(n)
        except HubError as exc:
            results.append(exc.code)
    threads = [threading.Thread(target=put, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    won = [r for r in results if isinstance(r, int)]
    assert len(won) == 1 and results.count("already-there") == 7
    assert folder.list().items[0].manifest.name == f"Writer {won[0]}" and folder.list().problems == ()


def test_bad_files_are_named_beside_the_good(folder, tmp_path):
    folder.add(item())
    d = folder.path / "items/era"
    (d / "x").mkdir()
    (d / "x/1.zip").write_bytes(b"hello")
    (d / "x/2.zip").write_bytes(item())                                  # a good item in the wrong place
    (tmp_path / "outside.zip").write_bytes(item(version=5))
    (d / "x/3.zip").symlink_to(tmp_path / "outside.zip")
    for _ in range(2):                                                   # the same when it is remembered
        got = folder.list()
        assert names(got) == [("Halo", "era", 2)]
        assert [p.detail.split(":")[0] for p in got.problems] == ["items/era/x/1.zip", "items/era/x/2.zip", "items/era/x/3.zip"]


def test_files_are_read_again_only_when_they_change(folder, monkeypatch):
    folder.add(item())
    looked = []
    look = Folder._look
    monkeypatch.setattr(Folder, "_look", lambda self, p: looked.append(p) or look(self, p))
    folder.list(), folder.list()
    assert len(looked) == 1
    folder.add(item(version=3))
    assert len(folder.list().items) == 2 and len(looked) == 2
    (folder.path / "items/era/a-era-3fa9c210/3.zip").unlink()
    assert len(folder.list().items) == 1


def test_a_file_changed_after_it_was_listed(folder):
    x = folder.add(item())
    (folder.path / x.file).write_bytes(item(name="Another"))
    assert refused(folder.fetch, x).code == "wrong-content"
    (folder.path / x.file).unlink()
    assert refused(folder.fetch, x).code == "unavailable"


def test_a_folder_that_is_not_there(tmp_path, folder):
    gone = Folder("Gone", tmp_path / "gone")
    folder.add(item())
    got = Hub([gone, folder]).list()
    assert names(got) == [("Halo", "era", 2)] and [p.source for p in got.problems] == ["Gone"]
    assert refused(gone.add, item()).code == "unavailable" and not gone.path.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write anywhere")
def test_a_folder_that_is_read_only(folder):
    folder.path.chmod(0o500)
    try:
        assert refused(folder.add, item()).code == "unavailable"
    finally:
        folder.path.chmod(0o700)


# ---- an address ----
@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return d / "c.pem"


class Site:
    """An https server on this machine: `pages` is path -> bytes, or (status, headers, bytes)."""

    def __init__(self, tls):
        self.pages, self.asked, site = {}, [], self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.asked.append(self.path)
                page = site.pages.get(self.path, (404, {}, b""))
                status, headers, body = page if isinstance(page, tuple) else (200, {}, page)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.root = f"https://localhost:{self.server.server_port}/hub/"
        self.client = httpx.Client(verify=ssl.create_default_context(cafile=str(tls)), timeout=5)

    def serve(self, folder):
        self.pages = {"/hub/" + p.relative_to(folder.path).as_posix(): p.read_bytes()
                      for p in folder.path.rglob("*") if p.is_file()}
        self.index(make_index(folder.path, "Public"))

    def index(self, d):
        self.pages["/hub/index.json"] = d if isinstance(d, (bytes, tuple)) else json.dumps(d).encode()

    def address(self, name="Public"):
        return Address(name, self.root + "index.json", self.client)


@pytest.fixture
def site(tls):
    s = Site(tls)
    yield s
    s.client.close()
    s.server.shutdown()
    s.server.server_close()


def test_an_address_holds_what_its_folder_does(site, folder):
    folder.add(item(version=1)), folder.add(item(version=2)), folder.add(item("character", PNG))
    site.serve(folder)
    a, hub = site.address(), Hub([site.address(), folder])
    assert [replace(x, source="Halo") for x in a.list().items] == list(folder.list().items) and not a.list().problems
    assert hub.get("era", "a-era-3fa9c210", source="Public") == hub.get("era", "a-era-3fa9c210", source="Halo")
    assert names(hub.list()) == [("Public", "era", 2), ("Public", "character", 2), ("Halo", "era", 2), ("Halo", "character", 2)]
    assert site.asked.count("/hub/index.json") == 2                      # once each: it is remembered


def test_it_is_asked_again_later_and_its_last_answer_is_kept(site, folder, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock[0])
    folder.add(item())
    site.serve(folder)
    a = site.address()
    assert len(a.list().items) == 1
    site.index((500, {}, b""))
    clock[0] += mod.FRESH - 1
    assert a.list().problems == ()
    clock[0] += 2
    got = a.list()
    assert len(got.items) == 1 and "500" in got.problems[0].detail       # still shown, and said
    n = len(site.asked)
    a.list()
    assert len(site.asked) == n                                          # not asked at every page
    clock[0] += mod.RETRY + 1
    site.serve(folder)
    assert a.list().problems == () and len(a.list().items) == 1


def test_a_file_that_is_not_the_one_listed(site, folder):
    x = folder.add(item())
    site.serve(folder)
    a = site.address()
    listed = a.list().items[0]
    good = site.pages["/hub/" + x.file]
    site.pages["/hub/" + x.file] = good[:-1] + b"x"
    assert refused(a.fetch, listed).code == "wrong-content"
    site.pages["/hub/" + x.file] = good + b"x" * 100_000
    assert refused(a.fetch, listed).code == "too-large"
    del site.pages["/hub/" + x.file]
    assert refused(a.fetch, listed).code == "unavailable"
    # An index that describes the file as something it isn't.
    d = make_index(folder.path, "Public")
    d["items"][0]["basis"] = "licensed"
    site.pages["/hub/" + x.file] = good
    site.index(d)
    b = site.address()
    assert refused(b.fetch, b.list().items[0]).code == "wrong-content"


def test_redirects(site, folder):
    folder.add(item())
    site.serve(folder)
    index = site.pages["/hub/index.json"]
    site.pages["/moved.json"] = index
    site.index((302, {"Location": "/moved.json"}, b""))
    assert len(site.address().list().items) == 1
    for to in (site.root.replace("https", "http") + "index.json", "file:///etc/passwd", "", site.root + "index.json"):
        site.index((302, {"Location": to} if to else {}, b""))           # the last one goes round for ever
        got = site.address().list()
        assert not got.items and got.problems, to


@pytest.mark.parametrize("bad, code", [
    (b"", "can't be read"), (b"<html>", "can't be read"), (b"[]", "can't be read"), ({"format": "x", "items": []}, "isn't a content hub"),
    ({"format": "jp_hub_index", "format_version": 1, "items": {}}, "isn't a content hub"),
    ({"format": "jp_hub_index", "format_version": 2, "items": []}, "newer app"), (b" " * (mod.MAX_INDEX + 1), "more than it should")])
def test_an_index_that_is_wrong(site, bad, code):
    site.index(bad)
    got = site.address().list()
    assert got.items == () and code in got.problems[0].detail


def test_a_bad_entry_does_not_hide_the_good(site, folder):
    folder.add(item()), folder.add(item("style"))
    d = make_index(folder.path, "Public")
    good = d["items"][0]
    d["items"] += [{**good, "version": 7, "file": "../../secret.zip"}, {**good, "version": 8, "file": "https://elsewhere/x.zip"},
                   {**good, "kind": "planet"}, {**good, "size": 10 ** 12}, {**good, "sha256": "x"}, dict(good), "x", None]
    site.index(d)
    got = site.address().list()
    assert len(got.items) == 2 and len(got.problems) == 8


def test_one_that_cannot_be_reached(folder, tls):
    folder.add(item())
    started = time.monotonic()
    nobody = Address("Nobody", "https://localhost:1/index.json")
    got = Hub([nobody, folder]).list()
    assert names(got) == [("Halo", "era", 2)] and got.problems[0].source == "Nobody" and time.monotonic() - started < 5


def test_a_certificate_nobody_vouches_for(site):
    got = Address("Public", site.root + "index.json").list()
    assert not got.items and "can't be reached" in got.problems[0].detail


# ---- the setting ----
def test_sources_from():
    assert sources_from(None) == sources_from(" ") == sources_from("[]") == []
    a, b = sources_from('[{"name": "Halo", "path": "/hub"}, {"name": "Public", "url": "https://example.org/index.json"}]')
    assert (type(a), a.name, str(a.path), type(b), b.url) == (Folder, "Halo", "/hub", Address, "https://example.org/index.json")
    for bad in ("x", "{}", '["x"]', '[{"path": "/hub"}]', '[{"name": "A"}]', '[{"name": "A", "path": "hub"}]',
                '[{"name": "A", "path": "/a", "url": "https://x/i"}]', '[{"name": "A", "url": "http://x/i"}]',
                '[{"name": "A", "url": "https://me:secret@x/i"}]', '[{"name": "A", "url": "https://"}]',
                '[{"name": "A", "url": "https://x:port/i"}]', '[{"name": "A", "path": "/a"}, {"name": "A", "path": "/b"}]'):
        e = refused(sources_from, bad)
        assert e.code == "bad-source" and "secret" not in e.detail, bad


# ---- the command ----
def test_index_is_made_and_checked(folder, capsys):
    d = str(folder.path)
    assert main(["index", d]) == 1 and "--name" in capsys.readouterr().err
    folder.add(item())
    assert main(["index", d, "--name", "Halo"]) == 0
    text = (folder.path / "index.json").read_text()
    entry = json.loads(text)["items"][0]
    data = (folder.path / entry["file"]).read_bytes()
    assert (entry["size"], entry["sha256"]) == (len(data), hashlib.sha256(data).hexdigest())
    assert main(["index", d, "--check"]) == 0 and main(["index", d]) == 0 and (folder.path / "index.json").read_text() == text
    folder.add(item(version=3))
    assert main(["index", d, "--check"]) == 1 and (folder.path / "index.json").read_text() == text
    assert main(["index", d]) == 0 and len(json.loads((folder.path / "index.json").read_text())["items"]) == 2


def test_a_public_index_may_have_fan_works(folder):
    folder.add(item(name="Mine")), folder.add(item("character", basis="fan work", name="Theirs"))
    d = str(folder.path)
    assert main(["index", d, "--name", "Public", "--public"]) == 0
    index = json.loads((folder.path / "index.json").read_text())
    assert index["public"] is True and {i["name"]: i["basis"] for i in index["items"]} == {"Mine": "original", "Theirs": "fan work"}


def test_an_index_with_a_bad_file_is_not_made(folder, capsys):
    folder.add(item())
    (folder.path / "items/era/a-era-3fa9c210/9.zip").write_bytes(b"x")
    assert main(["index", str(folder.path), "--name", "Halo"]) == 1 and "9.zip" in capsys.readouterr().err


def test_check(tmp_path, capsys):
    (tmp_path / "good.zip").write_bytes(item())
    (tmp_path / "bad.zip").write_bytes(b"x")
    assert main(["check", str(tmp_path / "good.zip")]) == 0 and "version 2" in capsys.readouterr().out
    assert main(["check", str(tmp_path / "good.zip"), str(tmp_path / "bad.zip"), str(tmp_path / "none.zip")]) == 1
    out = capsys.readouterr()
    assert out.err.count("refused") == 2 and out.out.count("version 2") == 1
