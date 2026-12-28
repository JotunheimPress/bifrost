import io
import json
import stat
import zipfile
from dataclasses import replace

import pytest

from bifrost.hub import HubError, Item, Manifest, Person, Suggestion, content_hash, mint, read, write
from bifrost.hub import item as mod

PNG = b"\x89PNG\r\n\x1a\n" + b"picture"
JPG = b"\xff\xd8\xff" + b"picture"
OTTO, WREN = "ottoline-pike-77c0e2ab", "wren-0a1b2c3d"


def manifest(kind="era", **kw):
    people = (Person(OTTO, "Ottoline Pike"), Person(WREN, "Wren", in_cast=False)) if kind in ("era", "setting") else ()
    return Manifest(**{**dict(kind=kind, id=f"a-{kind}-3fa9c210", version=2, name="Harbour, the long winter",
                              by="Someone", basis="original", licence="CC BY 4.0", rating="teen",
                              about="Two\nlines, café", published_at="2027-01-10T12:00:00+00:00",
                              suggests=(Suggestion("setting", "saltmarch-90be11d4", "Saltmarch", "How tides work"),),
                              characters=people), **kw})


LORE = [{"id": "l1", "name": "The ledger", "content": "She burned it.", "visibility": "restricted", "access": [OTTO]},
        {"id": "l2", "name": "The tide", "content": "It is late.", "visibility": "public", "access": []}]
CONTENT = {
    "setting": {"name": "Saltmarch", "rules": "Tides answer.", "lore": LORE},
    "era": {"name": "Harbour", "starts": "1890-01-01", "lore": LORE,
            "timeline": [{"id": "e1", "name": "The thaw", "on": "1890-03-01", "access": [WREN]}]},
    "character": {"name": "Ottoline Pike", "description": "A ferrywoman.", "extensions": {"x": 1.5}},
    "style": {"schema": "s", "version": 1, "name": "Oils"},
    "pack": {"items": [{"kind": "era", "id": "harbour-3fa9c210", "version": 1, "ticked": True},
                       {"kind": "character", "id": OTTO, "version": 3}]},
}


def make(kind="era", content=None, picture=None, **kw):
    return write(Item(manifest(kind, **kw), CONTENT[kind] if content is None else content, picture))


def unpack(data):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


def pack(files, method=zipfile.ZIP_DEFLATED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as zf:
        for name, data in files.items() if isinstance(files, dict) else files:
            zf.writestr(name, data)
    return out.getvalue()


def changed(_of="era", _content=None, **fields):
    """A file made by hand: the manifest's fields changed, None taking one out."""
    files = unpack(make(_of))
    m = {**json.loads(files["manifest.json"]), **fields}
    if _content is not None:
        files["item.json"] = json.dumps(_content).encode()
        m["content"] = content_hash(_content)
    files["manifest.json"] = json.dumps({k: v for k, v in m.items() if v is not None}).encode()
    return pack(files)


def code(data):
    with pytest.raises(HubError) as e:
        read(data)
    assert e.value.detail and e.value.detail == str(e.value)
    return e.value.code


# ---- it comes back the same ----
@pytest.mark.parametrize("kind", mod.KINDS)
@pytest.mark.parametrize("picture", [None, PNG, JPG])
def test_each_kind_comes_back_the_same(kind, picture):
    data = make(kind, picture=picture)
    got = read(data)
    assert got.content == CONTENT[kind] and got.picture == picture
    assert got.manifest == replace(manifest(kind), content=content_hash(CONTENT[kind]))
    assert write(got) == data                                      # the same item is the same bytes


def test_the_hash_is_of_what_it_says_not_how_it_is_written():
    assert content_hash({"a": 1, "b": [1, 2]}) == content_hash({"b": [1, 2], "a": 1})
    assert content_hash({"a": [1, 2]}) != content_hash({"a": [2, 1]})
    assert content_hash({"a": "é"}) != content_hash({"a": "e"})
    files = unpack(make("character"))
    files["item.json"] = json.dumps(dict(reversed(CONTENT["character"].items())), indent=8).encode()
    assert read(pack(files)).content == CONTENT["character"]


def test_ids_are_readable_and_new_each_time():
    a = mint("Ottoline Pike")
    assert a.startswith("ottoline-pike-") and a != mint("Ottoline Pike")
    assert mint("Café Zoë").startswith("cafe-zoe-")
    for name in ("", "海", "---", "a" * 500, "a" * 54 + " b", "x\n../y"):
        assert mod._is_id(mint(name)), name
    assert mint("海").startswith("item-")


def test_text_that_repeats_itself_is_still_readable():
    content = {"name": "Long", "rules": "a" * (2 * 1024 ** 2)}
    assert read(make("character", content)).content == content


def test_a_field_from_a_later_app_is_left_out():
    assert read(changed(colour="blue")).manifest == read(make()).manifest


# ---- it is refused, each for its own reason ----
def test_not_an_item():
    assert code(b"") == code(b"hello") == code(make()[:-30]) == "not-an-item"
    assert code(pack({"item.json": b"{}"})) == "not-an-item"
    assert code(changed(format="whimsy_adventure")) == "not-an-item"


def test_a_newer_format_and_an_unknown_kind():
    assert code(changed(format_version=2)) == "newer-format"
    assert code(changed(format_version=2, kind="planet")) == "newer-format"   # the reason that helps
    assert code(changed(kind="planet")) == "unknown-kind"
    for v in (0, -1, True, "1", None, 1.0):
        assert code(changed(format_version=v)) == "bad-manifest", v


def test_changed_content():
    files = unpack(make())
    files["item.json"] = files["item.json"].replace(b"burned", b"hidden")
    assert code(pack(files)) == "wrong-content"


@pytest.mark.parametrize("name", ["../item.json", "/etc/passwd", "notes.txt", "a/", "portrait.webp", "ITEM.json"])
def test_a_file_that_does_not_belong(name):
    assert code(pack({**unpack(make()), name: b"x"})) == "unsafe"


def test_a_link():
    files = unpack(make())
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            if name == "item.json":
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, data)
    assert code(out.getvalue()) == "unsafe"


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_the_same_file_twice():
    files = unpack(make(picture=PNG))
    assert code(pack([*files.items(), ("item.json", files["item.json"])])) == "unsafe"
    assert code(pack({**files, "portrait.jpg": JPG})) == "unsafe"


def test_too_much():
    files = unpack(make())
    assert code(pack({**files, "portrait.png": PNG + b"\0" * (9 * 1024 ** 2)})) == "unsafe"           # a bomb
    assert code(pack({**files, "portrait.png": b"\0" * (mod.MAX_FILE + 1)})) == "too-large"
    assert code(pack({**files, "manifest.json": b" " * (mod.MAX_MANIFEST + 1)})) == "too-large"
    assert code(b"\0" * (mod.MAX_ITEM + 1)) == "too-large"
    assert code(pack({str(n): b"" for n in range(mod.MAX_FILES + 1)})) == "too-large"


def test_a_header_that_lies_about_its_size():
    data = pack({**unpack(make()), "portrait.png": PNG + b"\0" * (9 * 1024 ** 2)})
    real = (len(PNG) + 9 * 1024 ** 2).to_bytes(4, "little")
    assert data.count(real) == 2
    assert code(data.replace(real, (1000).to_bytes(4, "little"))) in ("not-an-item", "unsafe")


def test_broken_json():
    files = unpack(make())
    for bad in (b"", b"[]", b"{", b'{"a": NaN}', b'{"a": 1e999}', b'{"a": "\\u0000"}', b'{"a": "\\ud800"}', b"\xff",
                b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"):
        assert code(pack({**files, "item.json": bad})) == "bad-content", bad[:20]
        assert code(pack({**files, "manifest.json": bad})) == "bad-manifest", bad[:20]
    files.pop("item.json")
    assert code(pack(files)) == "bad-content"


@pytest.mark.parametrize("fields", [
    {"id": "Harbour"}, {"id": "harbour-3fa9c21"}, {"id": "../x-3fa9c210"}, {"id": "a" * 60 + "-3fa9c210"}, {"id": None},
    {"id": "harbour-3fa9c210\n"}, {"version": 0}, {"version": True}, {"version": "1"}, {"version": 10 ** 9},
    {"basis": "mine"}, {"rating": None}, {"licence": "x" * 81}, {"by": ""}, {"name": ""}, {"name": "x" * 81}, {"name": 3},
    {"name": "two\nlines"}, {"about": "x" * 601}, {"about": "a\x1b[31m"}, {"published_at": "yesterday"},
    {"published_at": "2027-01-10T12:00:00"}, {"content": "abc"}, {"suggests": "x"}, {"suggests": [1]},
    {"suggests": [{"kind": "planet", "id": OTTO}]}, {"suggests": [{"kind": "era", "id": "x"}]},
    {"suggests": [{"kind": "style", "id": OTTO, "why": "x" * 201}]}, {"characters": [{"id": OTTO}, {"id": OTTO}]},
    {"characters": [{"id": f"p-{n:08x}"} for n in range(201)]}])
def test_a_manifest_that_is_wrong(fields):
    assert code(changed(**fields)) == "bad-manifest"


def test_only_a_world_lists_characters():
    assert code(changed("character", characters=[{"id": WREN}])) == "bad-manifest"


@pytest.mark.parametrize("kind, content", [
    ("era", {"cast": []}), ("era", {"builds_on": "x"}), ("era", {"project_id": "x"}), ("era", {"extra": {}}),
    ("setting", {"timeline": []}), ("character", {"image": "x"}), ("character", {"project_id": "x"}),
    ("era", {"lore": {}}), ("era", {"lore": ["x"]}), ("era", {"lore": [{"name": "no id"}]}),
    ("era", {"lore": [{"id": "a"}, {"id": "a"}]}), ("era", {"lore": [{"id": "a", "access": ["stranger-00000000"]}]}),
    ("era", {"lore": [{"id": "a", "access": OTTO}]}), ("era", {"lore": [{"id": "a", "access": [["x"]]}]}),
    ("era", {"timeline": [{"id": "a", "access": ["5177151d-5217"]}]}),
    ("pack", {}), ("pack", {"items": []}), ("pack", {"items": ["x"]}), ("pack", {"items": [{"kind": "era"}]}),
    ("pack", {"items": [{"kind": "pack", "id": OTTO, "version": 1}]}),
    ("pack", {"items": [{"kind": "era", "id": OTTO, "version": 1}] * 2}),
    ("pack", {"items": [{"kind": "era", "id": OTTO, "version": 1, "ticked": "no"}]})])
def test_content_that_is_wrong(kind, content):
    assert code(changed(kind, content)) == "bad-content"
    with pytest.raises(HubError):                                  # and it is never written either
        make(kind, content)


def test_a_picture_that_is_not_one():
    assert code(pack({**unpack(make()), "portrait.png": JPG})) == "bad-content"
    for picture in (b"", b"RIFF....WEBP", b"<svg/>"):
        with pytest.raises(HubError) as e:
            make(picture=picture)
        assert e.value.code == "bad-content"


def test_what_cannot_be_json_is_not_written():
    for content in ({"a": float("nan")}, {"a": object()}, {"a": "\ud800"}, {"a": b"x"}):
        with pytest.raises(HubError) as e:
            make("character", content)
        assert e.value.code == "bad-content"


def test_a_fan_work_needs_no_licence():
    m = Manifest(kind="character", id=OTTO, version=1, name="Otto", by="Someone", basis="fan work", rating="teen")
    assert (read(write(Item(m, {"name": "Otto"}))).manifest.basis, m.licence) == ("fan work", "")
    old = {k: v for k, v in read(write(Item(m, {"name": "Otto"}))).manifest.to_dict().items() if k != "licence"}
    assert Manifest.from_dict(old).licence == ""
