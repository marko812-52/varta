"""Етап 5: розбір маніфестів і lock-файлів, порівняння версій, purl, обхід папки.

Усе офлайн і лише на рядках/тимчасових папках. Жодного менеджера пакетів не запускаємо —
так само, як і сам інструмент.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import pytest

from varta.code import parsers_js, parsers_other, parsers_python
from varta.code.deps import build_inventory, missing_locks
from varta.code.files import ProjectTree
from varta.code.inventory import Dependency, Ecosystem, safe_url
from varta.code.versions import compare, compare_generic, compare_semver

INTEGRITY = "sha512-" + "Q" * 86 + "=="


def by_name(deps: list[Dependency]) -> dict[str, Dependency]:
    return {d.name: d for d in deps}


# --- Python -----------------------------------------------------------------------------------------


def test_requirements_pins_ranges_vcs_and_options() -> None:
    text = (
        "# коментар\n"
        "--extra-index-url http://pypi.internal.invalid/simple\n"
        "--trusted-host pypi.internal.invalid\n"
        "Django==3.2.0  # LTS\n"
        "requests>=2.0,<3\n"
        "PyYAML === 5.3\n"
        "flask[async]==2.0.1 ; python_version >= '3.8'\n"
        "mylib @ git+https://github.com/example/mylib.git@main\n"
        "pinned @ git+https://github.com/example/pinned.git@3f2b8c1e9a4d4e7b8c2a1d5e6f7a8b9c0d1e2f3a\n"
        "-e ./local-package\n"
        "long-line==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n"
    )
    manifest, deps = parsers_python.parse_requirements(text, "requirements.txt")
    d = by_name(deps)
    assert d["Django"].version == "3.2.0" and d["Django"].line == 4
    assert d["requests"].version is None and d["requests"].spec
    assert d["PyYAML"].version == "5.3"
    assert d["flask"].version == "2.0.1"
    assert d["mylib"].source == "git" and not d["mylib"].pinned_ref
    assert d["pinned"].source == "git" and d["pinned"].pinned_ref
    assert d["local-package"].source == "path"
    assert d["long-line"].hashes == [("sha256", "a" * 64)]
    assert manifest.has_hash_mode
    assert "requests" in manifest.unpinned
    options = {r.option: r for r in manifest.registries}
    assert options["extra-index-url"].url.startswith("http://")
    assert options["trusted-host"].insecure_tls


def test_requirements_strip_credentials_from_urls() -> None:
    # Пароль генерується під час тесту — у репозиторії немає рядків, схожих на облікові дані.
    password = secrets.token_urlsafe(12)
    _, deps = parsers_python.parse_requirements(
        f"priv @ git+https://user:{password}@git.invalid/priv.git@v1\n", "requirements.txt"
    )
    assert deps[0].source_url is not None
    assert password not in deps[0].source_url
    assert safe_url(f"https://u:{password}@h.invalid/x") == "https://h.invalid/x"


def test_pipfile_lock_poetry_lock_uv_lock() -> None:
    pipfile_lock = {
        "_meta": {
            "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}]
        },
        "default": {"django": {"version": "==3.2.0", "hashes": ["sha256:" + "b" * 64]}},
        "develop": {"pytest": {"version": "==6.0.0", "hashes": []}},
    }
    _, deps = parsers_python.parse_pipfile_lock(json.dumps(pipfile_lock), "Pipfile.lock")
    d = by_name(deps)
    assert d["django"].version == "3.2.0" and d["django"].hashes
    assert d["pytest"].dev

    poetry = (
        '[[package]]\nname = "requests"\nversion = "2.19.0"\ncategory = "main"\n'
        'files = [{file = "requests-2.19.0.tar.gz", hash = "sha256:' + "c" * 64 + '"}]\n'
    )
    _, deps = parsers_python.parse_poetry_lock(poetry, "poetry.lock")
    assert deps[0].name == "requests" and deps[0].version == "2.19.0"
    assert deps[0].hashes

    uv = (
        'version = 1\n[[package]]\nname = "pyyaml"\nversion = "5.3"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'sdist = { url = "https://files.invalid/pyyaml-5.3.tar.gz", hash = "sha256:'
        + "d"
        * 64
        + '", upload-time = "2020-01-06T00:00:00Z" }\n'
        '[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    )
    _, deps = parsers_python.parse_uv_lock(uv, "uv.lock")
    d = by_name(deps)
    assert d["pyyaml"].version == "5.3" and d["pyyaml"].hashes
    assert d["pyyaml"].published is not None and d["pyyaml"].published.year == 2020
    # Сам проєкт (editable) — не стороння залежність.
    assert "myapp" not in d or d["myapp"].source == "path"


# --- JavaScript -------------------------------------------------------------------------------------


def test_package_json_and_lock_v3() -> None:
    pkg = {
        "scripts": {"postinstall": "node x.js", "test": "jest"},
        "dependencies": {"lodash": "^4.17.4", "own": "git+https://github.com/x/own.git#main"},
        "devDependencies": {"jest": "29.0.0"},
    }
    manifest, deps = parsers_js.parse_package_json(json.dumps(pkg), "package.json")
    assert manifest.install_scripts == {"postinstall": "node x.js"}
    d = by_name(deps)
    assert d["lodash"].version is None
    assert d["own"].source == "git"
    assert d["jest"].dev

    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.4", "integrity": "sha512-" + "A" * 86 + "=="},
            "node_modules/@scope/pkg": {"version": "1.0.0", "integrity": "sha1-" + "B" * 27 + "="},
            "node_modules/a/node_modules/lodash": {"version": "3.0.0"},
            "node_modules/sass": {
                "version": "1.0.0",
                "hasInstallScript": True,
                "integrity": INTEGRITY,
            },
            "node_modules/old": {
                "version": "2.0.0",
                "deprecated": "use new",
                "integrity": INTEGRITY,
            },
            "node_modules/linked": {"link": True, "resolved": "../linked"},
        },
    }
    manifest, deps = parsers_js.parse_package_lock(json.dumps(lock), "package-lock.json")
    assert manifest.is_lock
    names = sorted((d.name, d.version) for d in deps)
    assert ("lodash", "4.17.4") in names and ("lodash", "3.0.0") in names
    assert ("@scope/pkg", "1.0.0") in names
    by_key = {(x.name, x.version): x for x in deps}
    assert by_key[("sass", "1.0.0")].install_script
    assert by_key[("old", "2.0.0")].deprecated == "use new"
    # Без integrity лише вкладений lodash 3.0.0 (link — не пакет з реєстру).
    assert manifest.unhashed == 1


def test_yarn_lock_v1_and_pnpm_lock() -> None:
    yarn = (
        "# yarn lockfile v1\n\n"
        '"lodash@^4.17.0", lodash@^4.17.4:\n'
        '  version "4.17.4"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.4.tgz#abc"\n'
        "  integrity sha512-" + "C" * 86 + "==\n\n"
        '"@babel/core@^7.0.0":\n'
        '  version "7.1.0"\n'
        '  resolved "http://registry.insecure.invalid/@babel/core/-/core-7.1.0.tgz"\n'
    )
    manifest, deps = parsers_js.parse_yarn_lock(yarn, "yarn.lock")
    d = by_name(deps)
    assert d["lodash"].version == "4.17.4"
    assert d["@babel/core"].version == "7.1.0"
    assert manifest.unhashed == 1

    pnpm = (
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  lodash@4.17.4:\n"
        "    resolution: {integrity: sha512-" + "D" * 86 + "==}\n"
        "  '@types/node@20.1.0':\n"
        "    resolution: {integrity: sha512-" + "E" * 86 + "==}\n"
        "    requiresBuild: true\n"
    )
    manifest, deps = parsers_js.parse_pnpm_lock(pnpm, "pnpm-lock.yaml")
    d = by_name(deps)
    assert d["lodash"].version == "4.17.4"
    assert d["@types/node"].version == "20.1.0"


def test_npmrc_registry_and_tls() -> None:
    manifest = parsers_js.parse_npmrc(
        "registry=http://npm.invalid/\nstrict-ssl=false\n//npm.invalid/:_authToken=${NPM_TOKEN}\n",
        ".npmrc",
    )
    assert any(r.url.startswith("http://") for r in manifest.registries)
    assert any(r.insecure_tls for r in manifest.registries)


# --- Go, Rust, Java, Ruby, PHP --------------------------------------------------------------------------


def test_go_mod_and_go_sum() -> None:
    text = (
        "module example.invalid/app\n\ngo 1.21\n\n"
        "require (\n\tgolang.org/x/text v0.3.0\n\tgithub.com/x/y v1.2.3 // indirect\n)\n"
        "require github.com/single/line v2.0.0+incompatible\n"
        "replace github.com/x/y => ../y\n"
    )
    _, deps = parsers_other.parse_go_mod(text, "go.mod")
    d = by_name(deps)
    assert d["golang.org/x/text"].version == "0.3.0"  # без «v», як в OSV
    assert d["github.com/x/y"].direct is False
    assert d["github.com/single/line"].version == "2.0.0+incompatible"
    sums = parsers_other.parse_go_sum(
        "golang.org/x/text v0.3.0 h1:abc=\ngolang.org/x/text v0.3.0/go.mod h1:def=\n"
    )
    assert ("golang.org/x/text", "0.3.0") in sums


def test_cargo_lock() -> None:
    text = (
        "version = 3\n\n"
        '[[package]]\nname = "smallvec"\nversion = "1.6.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "' + "e" * 64 + '"\n\n'
        '[[package]]\nname = "myapp"\nversion = "0.1.0"\n'
    )
    manifest, deps = parsers_other.parse_cargo_lock(text, "Cargo.lock")
    d = by_name(deps)
    assert d["smallvec"].version == "1.6.0" and d["smallvec"].hashes
    assert "myapp" not in d or d["myapp"].source == "path"
    assert manifest.is_lock


def test_pom_properties_ranges_and_http_repo() -> None:
    pom = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <repositories><repository><url>http://maven.invalid/repo</url></repository></repositories>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId>
      <version>[2.9,)</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version>
      <scope>test</scope></dependency>
  </dependencies>
</project>"""
    manifest, deps = parsers_other.parse_pom(pom, "pom.xml")
    d = by_name(deps)
    assert d["org.apache.logging.log4j:log4j-core"].version == "2.14.1"
    assert d["com.fasterxml.jackson.core:jackson-databind"].version is None
    assert d["junit:junit"].dev
    assert any(r.url.startswith("http://") for r in manifest.registries)


def test_pom_rejects_xxe() -> None:
    evil = """<?xml version="1.0"?>
<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<project><dependencies><dependency><groupId>&x;</groupId></dependency></dependencies></project>"""
    with pytest.raises(parsers_other.UnsafeXml):
        parsers_other.parse_pom(evil, "pom.xml")


def test_gemfile_lock_and_composer_lock() -> None:
    gem = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    rails (6.0.0)\n      actionpack (= 6.0.0)\n    nokogiri (1.10.0-x86_64-linux)\n\n"
        "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 6.0.0)\n"
    )
    _, deps = parsers_other.parse_gemfile_lock(gem, "Gemfile.lock")
    d = by_name(deps)
    assert d["rails"].version == "6.0.0"
    assert d["nokogiri"].version == "1.10.0"
    assert "actionpack" not in d  # вкладений рядок — вимога, а не встановлений пакет

    composer = {
        "packages": [
            {"name": "monolog/monolog", "version": "v1.25.0", "dist": {"shasum": ""}},
        ],
        "packages-dev": [{"name": "phpunit/phpunit", "version": "8.0.0"}],
    }
    _, deps = parsers_other.parse_composer_lock(json.dumps(composer), "composer.lock")
    d = by_name(deps)
    assert d["monolog/monolog"].version == "1.25.0"
    assert d["phpunit/phpunit"].dev


# --- версії й purl ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("eco", "a", "b", "expected"),
    [
        (Ecosystem.PYPI, "3.2.0", "3.2.14", -1),
        (Ecosystem.PYPI, "1.0rc1", "1.0", -1),
        (Ecosystem.PYPI, "1.0.post1", "1.0", 1),
        (Ecosystem.PYPI, "2.0", "2.0.0", 0),
        (Ecosystem.NPM, "1.2.0", "1.10.0", -1),
        (Ecosystem.NPM, "1.0.0-alpha", "1.0.0", -1),
        (Ecosystem.NPM, "1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
        (Ecosystem.GO, "v0.3.0", "0.3.8", -1),
        (Ecosystem.MAVEN, "2.0-beta9", "2.14.1", -1),
    ],
)
def test_version_compare(eco: Ecosystem, a: str, b: str, expected: int) -> None:
    assert compare(eco, a, b) == expected


def test_compare_helpers_are_antisymmetric() -> None:
    for a, b in [("1.2.3", "1.2.10"), ("1.0.0-rc.1", "1.0.0")]:
        assert compare_semver(a, b) == -compare_semver(b, a)
    assert compare_generic("2.14.1", "2.15.0") < 0


def test_purl() -> None:
    def dep(eco: Ecosystem, name: str, version: str | None = "1.0.0") -> str:
        return Dependency(eco, name, version, "m").purl

    assert dep(Ecosystem.PYPI, "PyYAML", "5.3") == "pkg:pypi/pyyaml@5.3"
    assert dep(Ecosystem.NPM, "@babel/core") == "pkg:npm/%40babel/core@1.0.0"
    assert dep(Ecosystem.MAVEN, "org.apache.logging.log4j:log4j-core", "2.14.1") == (
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    )
    assert dep(Ecosystem.GO, "golang.org/x/text", "v0.3.0") == "pkg:golang/golang.org/x/text@v0.3.0"
    assert dep(Ecosystem.PYPI, "jinja2", None) == "pkg:pypi/jinja2"


# --- обхід папки та інвентар ------------------------------------------------------------------------


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_tree_skips_vendor_dirs_and_binary(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "django==3.2.0\n")
    _write(tmp_path, "node_modules/lodash/package.json", '{"dependencies": {"x": "1.0.0"}}')
    _write(tmp_path, ".venv/lib/requirements.txt", "evil==1.0\n")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binary")
    tree = ProjectTree(tmp_path)
    rels = {f.rel for f in tree.files()}
    assert "requirements.txt" in rels
    assert not any(r.startswith(("node_modules/", ".venv/")) for r in rels)
    png = next((f for f in tree.files() if f.rel == "image.png"), None)
    assert png is None or tree.read_text(png) is None


def test_inventory_prefers_lock_and_reports_missing_locks(tmp_path: Path) -> None:
    _write(tmp_path, "web/package.json", json.dumps({"dependencies": {"lodash": "^4.17.4"}}))
    _write(
        tmp_path,
        "web/package-lock.json",
        json.dumps(
            {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.4"}}}
        ),
    )
    _write(tmp_path, "svc/go.mod", "module x\n\nrequire golang.org/x/text v0.3.0\n")
    _write(tmp_path, "broken/package-lock.json", "{not json")
    tree = ProjectTree(tmp_path)
    inventory = build_inventory(tree)
    resolved = {(d.name, d.version) for d in inventory.resolved()}
    assert ("lodash", "4.17.4") in resolved
    assert ("golang.org/x/text", "0.3.0") in resolved
    missing = {m.path for m in missing_locks(inventory, tree)}
    assert "svc/go.mod" in missing and "web/package.json" not in missing
    assert any("broken/package-lock.json" in p for p in inventory.problems)


def test_tree_does_not_follow_symlinks_outside(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside, "secret.txt", "x")
    project = tmp_path / "project"
    _write(project, "requirements.txt", "django==3.2.0\n")
    try:
        (project / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink недоступний (Windows без прав розробника)")
    rels = {f.rel for f in ProjectTree(project).files()}
    assert not any(r.startswith("link/") for r in rels)


def test_peer_dependency_is_declared_but_not_assumed_installed() -> None:
    root = {"peerDependencies": {"peer-example": "1.0.0"}}
    _, deps = parsers_js.parse_package_json(json.dumps(root), "package.json")
    assert deps[0].name == "peer-example" and deps[0].direct
    assert deps[0].spec == "1.0.0" and deps[0].version is None
    lock = {"packages": {"": root, "node_modules/peer-example": {"version": "1.0.1"}}}
    _, locked = parsers_js.parse_package_lock(json.dumps(lock), "package-lock.json")
    assert locked[0].direct and locked[0].version == "1.0.1"
