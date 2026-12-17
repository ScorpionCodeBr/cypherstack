"""Windows packaging: pinned bytes, allowlist, version, layout.

No network: the embeddable Python and the native wheels are
staged as small fake zips with the real layout, so the tests pin
the builder's discipline (what may enter, what must be present,
what is refused) without downloading anything. The real pinned
hashes are exercised by the actual build, recorded in
docs/RELEASE_WINDOWS.md.
"""

import io
import json
import zipfile
from pathlib import Path

import pytest

from cypherstack import winpackage as wp


def _zip(members: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, raw in members.items():
            archive.writestr(name, raw)
    return buffer.getvalue()


def _fake_embed() -> bytes:
    members = {name: b"MZ" + name.encode()
               for name in wp._REQUIRED_EMBED_ENTRIES}
    members["python312.zip"] = b"PK\x05\x06" + b"\0" * 18
    return _zip(members)


def _fake_wheels() -> dict:
    return {
        wp.WHEELS[0]["filename"]: _zip({
            "nacl/_sodium.pyd": b"MZsodium",
            "nacl/signing.py": b"# signing\n",
            "pynacl-1.6.2.dist-info/licenses/LICENSE": b"Apache\n",
        }),
        wp.WHEELS[1]["filename"]: _zip({
            "_cffi_backend.cp312-win_amd64.pyd": b"MZcffi",
            "cffi/__init__.py": b"# cffi\n",
        }),
        wp.WHEELS[2]["filename"]: _zip({
            "pycparser/__init__.py": b"# pycparser\n",
        }),
    }


def _tree(tmp: Path, version="9.8.7", desktop=True) -> Path:
    (tmp / "cypherstack").mkdir(parents=True)
    (tmp / "frontend" / "dist" / "assets").mkdir(parents=True)
    (tmp / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools"]\n\n'
        f'[project]\nname = "cypherstack"\nversion = "{version}"\n'
        '\n[tool.other]\nversion = "0.0.1"\n', encoding="utf-8")
    (tmp / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (tmp / "cypherstack" / "__init__.py").write_text(
        '__version__ = "0.0.0"\n', encoding="utf-8")
    if desktop:
        (tmp / "cypherstack" / "desktop.py").write_text(
            'print("desktop")\n', encoding="utf-8")
    (tmp / "cypherstack" / "secret-notes.txt").write_text(
        "never ships\n", encoding="utf-8")
    (tmp / "frontend" / "dist" / "index.html").write_text(
        "<title>CypherStack</title>\n", encoding="utf-8")
    (tmp / "frontend" / "dist" / "assets" / "app.js").write_text(
        "// reader\n", encoding="utf-8")
    return tmp


def test_version_is_read_from_pyproject_project_table(tmp_path):
    assert wp.read_version(_tree(tmp_path)) == "9.8.7"


def test_non_numeric_version_refuses(tmp_path):
    with pytest.raises(wp.WindowsPackageError):
        wp.read_version(_tree(tmp_path, version="1.0rc1"))


def test_pyz_carries_reader_and_only_the_allowlist(tmp_path):
    source = _tree(tmp_path)
    version, files = wp.package_files(
        source, embed_raw=_fake_embed(), wheel_raws=_fake_wheels())
    assert version == "9.8.7"
    with zipfile.ZipFile(io.BytesIO(files["cypherstack.pyz"])) as zf:
        names = set(zf.namelist())
        assert "cypherstack/web/index.html" in names
        assert "cypherstack/web/assets/app.js" in names
        assert "cypherstack/desktop.py" in names
        assert "__main__.py" in names
        assert not any("secret" in n for n in names)
        assert zf.read(
            "cypherstack/_packaged_version.txt") == b"9.8.7\n"
    # The reader also ships as real files, and the native code is
    # outside the zip, where Windows can actually load it.
    assert files["web/index.html"].startswith(b"<title>")
    assert files["vendor/nacl/_sodium.pyd"] == b"MZsodium"
    assert "vendor/_cffi_backend.cp312-win_amd64.pyd" in files
    pth = files["python/" + wp._PTH_NAME].decode()
    assert "..\\cypherstack.pyz" in pth and "..\\vendor" in pth
    assert "import site" not in pth


def test_missing_desktop_refuses_the_build(tmp_path):
    with pytest.raises(wp.WindowsPackageError, match="desktop"):
        wp.package_files(_tree(tmp_path, desktop=False),
                         embed_raw=_fake_embed(),
                         wheel_raws=_fake_wheels())


def test_missing_reader_refuses_instead_of_shipping_nothing(tmp_path):
    source = _tree(tmp_path)
    (source / "frontend" / "dist" / "index.html").unlink()
    with pytest.raises(wp.WindowsPackageError, match="reader"):
        wp.package_files(source, build_frontend=False,
                         embed_raw=_fake_embed(),
                         wheel_raws=_fake_wheels())


def test_build_is_deterministic_and_verifies(tmp_path):
    source = _tree(tmp_path / "src")
    kwargs = dict(embed_raw=_fake_embed(), wheel_raws=_fake_wheels())
    one = wp.build_windows_package(source, tmp_path / "a", **kwargs)
    two = wp.build_windows_package(source, tmp_path / "b", **kwargs)
    assert one.package_sha256 == two.package_sha256
    assert Path(one.package).name == "CypherStack-9.8.7-windows.zip"
    report = wp.verify_windows_package(one.package, one.checksum_file)
    assert report.ok, report.problems
    assert report.version == "9.8.7"


def test_manifest_records_every_third_party_pin(tmp_path):
    _, files = wp.package_files(
        _tree(tmp_path), embed_raw=_fake_embed(),
        wheel_raws=_fake_wheels())
    manifest = json.loads(files["manifest.json"])
    assert manifest["python"]["embed_zip_sha256"] == \
        wp.EMBED_PYTHON_SHA256
    assert [w["name"] for w in manifest["vendor"]] == \
        ["PyNaCl", "cffi", "pycparser"]
    assert all(len(w["sha256"]) == 64 for w in manifest["vendor"])
    # The cffi wheel must match the bundled interpreter's ABI.
    assert "cp312" in manifest["vendor"][1]["filename"]
    assert wp.EMBED_PYTHON_VERSION.startswith("3.12.")


def test_pinned_bytes_are_refused_on_hash_mismatch(tmp_path):
    bogus = tmp_path / "python.zip"
    bogus.write_bytes(b"not the pinned interpreter")
    with pytest.raises(wp.WindowsPackageError, match="refusing"):
        wp.fetch_embed_zip(explicit=str(bogus))


def test_wheel_with_traversal_entry_refuses(tmp_path):
    wheels = _fake_wheels()
    wheels[wp.WHEELS[2]["filename"]] = _zip({
        "pycparser/__init__.py": b"x", "../evil.py": b"x"})
    with pytest.raises(wp.WindowsPackageError, match="unsafe"):
        wp.package_files(_tree(tmp_path), embed_raw=_fake_embed(),
                         wheel_raws=wheels)


def test_embed_missing_pythonw_refuses(tmp_path):
    members = {n: b"MZ" for n in wp._REQUIRED_EMBED_ENTRIES
               if n != "pythonw.exe"}
    with pytest.raises(wp.WindowsPackageError, match="pythonw"):
        wp.package_files(_tree(tmp_path), embed_raw=_zip(members),
                         wheel_raws=_fake_wheels())


def test_installer_script_is_portuguese_per_user_and_keeps_data():
    root = Path(__file__).resolve().parent.parent
    nsi = (root / "packaging" / "windows"
           / "cypherstack.nsi").read_text(encoding="utf-8")
    assert "RequestExecutionLevel user" in nsi
    assert 'MUI_LANGUAGE "PortugueseBR"' in nsi
    assert "$LOCALAPPDATA\\Programs\\CypherStack" in nsi
    assert "pythonw.exe" in nsi  # no black terminal
    assert "NÃO serão apagados" in nsi  # uninstall keeps identity
    # The uninstaller removes the program folder only.
    uninstall = nsi.split('Section "Uninstall"', 1)[1]
    assert 'RMDir /r "$INSTDIR"' in uninstall
    assert "$LOCALAPPDATA\\CypherStack" not in \
        uninstall.split("SectionEnd")[0].replace(
            "; %LOCALAPPDATA%\\CypherStack", "")
    # Version comes from the builder, never written down here.
    assert "${VERSION}" in nsi
    assert '!define VERSION "' not in nsi
