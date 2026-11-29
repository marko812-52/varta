"""Розбір файлів залежностей Go (go.mod, go.sum), Rust (Cargo.lock, Cargo.toml), Java (pom.xml),
Ruby (Gemfile.lock, Gemfile) і PHP (composer.lock, composer.json). Усе — як текст.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET

from sec_auditor.code.inventory import Dependency, Ecosystem, Manifest, RegistryRef, safe_url

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


# --- Go ------------------------------------------------------------------------------------


def parse_go_mod(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    """`require` (одиночні й блоки) і `replace`. Go завжди фіксує точні версії модулів."""
    manifest = Manifest(path=rel, kind="go.mod", ecosystem=Ecosystem.GO, is_lock=False)
    deps: list[Dependency] = []
    replaced: dict[str, str] = {}
    block: str | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if not line:
            continue
        if line.endswith("(") and line.split()[0] in ("require", "replace", "exclude", "retract"):
            block = line.split()[0]
            continue
        if line == ")":
            block = None
            continue
        words = line.split()
        verb = block
        if block is None:
            verb, words = words[0], words[1:]
        if verb == "require" and len(words) >= 2:
            deps.append(
                Dependency(
                    Ecosystem.GO,
                    words[0],
                    words[1].lstrip("v"),
                    rel,
                    spec=words[1],
                    line=number,
                    direct=not indirect,
                )
            )
        elif verb == "replace" and "=>" in words:
            arrow = words.index("=>")
            replacement = words[arrow + 1 :]
            if replacement:
                replaced[words[0]] = replacement[0]
    for dep in deps:
        target = replaced.get(dep.name)
        if target is None:
            continue
        if target.startswith((".", "/")):
            dep.source, dep.version = "path", None  # локальна копія модуля
        else:
            dep.source, dep.source_url = "url", target
    return manifest, deps


def parse_go_sum(text: str) -> set[tuple[str, str]]:
    """(модуль, версія) з go.sum, для яких є хеш вмісту модуля (не лише go.mod)."""
    pairs: set[tuple[str, str]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and not parts[1].endswith("/go.mod"):
            pairs.add((parts[0], parts[1].lstrip("v")))
    return pairs


# --- Rust -------------------------------------------------------------------------------------


def parse_cargo_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="Cargo.lock", ecosystem=Ecosystem.CARGO, is_lock=True)
    old_checksums = (data.get("metadata") or {}) if isinstance(data.get("metadata"), dict) else {}
    deps: list[Dependency] = []
    registries: set[str] = set()
    for pkg in data.get("package", []) or []:
        name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
        source = str(pkg.get("source", ""))
        if not name or not source:
            continue  # без source — крейти самого робочого простору
        if source.startswith("git+"):
            commit = source.rsplit("#", 1)[-1]
            deps.append(
                Dependency(
                    Ecosystem.CARGO,
                    name,
                    version,
                    rel,
                    source="git",
                    source_url=safe_url(source.removeprefix("git+").split("#")[0]),
                    pinned_ref=bool(_SHA_RE.match(commit)),
                )
            )
            continue
        checksum = pkg.get("checksum") or next(
            (v for k, v in old_checksums.items() if k.startswith(f"checksum {name} {version} ")),
            None,
        )
        dep = Dependency(Ecosystem.CARGO, name, version, rel)
        if checksum:
            dep.hashes = [("sha256", str(checksum))]
        else:
            manifest.unhashed += 1
        if source.startswith(("registry+", "sparse+")):
            registries.add(source.split("+", 1)[1])
        deps.append(dep)
    for url in sorted(registries):
        manifest.registries.append(
            RegistryRef(url=safe_url(url) or url, manifest=rel, option="registry")
        )
    return manifest, deps


def parse_cargo_toml(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="Cargo.toml", ecosystem=Ecosystem.CARGO, is_lock=False)
    deps: list[Dependency] = []
    for section, dev in (
        ("dependencies", False),
        ("dev-dependencies", True),
        ("build-dependencies", True),
    ):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, dict):
                if "git" in spec:
                    rev = str(spec.get("rev", ""))
                    deps.append(
                        Dependency(
                            Ecosystem.CARGO,
                            name,
                            None,
                            rel,
                            direct=True,
                            dev=dev,
                            source="git",
                            source_url=safe_url(str(spec["git"])),
                            pinned_ref=bool(_SHA_RE.match(rev)),
                        )
                    )
                    continue
                if "path" in spec:
                    continue
                spec = spec.get("version", "*")
            deps.append(
                Dependency(Ecosystem.CARGO, name, None, rel, spec=str(spec), direct=True, dev=dev)
            )
    return manifest, deps


# --- Java (Maven) -----------------------------------------------------------------------------


class UnsafeXml(ValueError):
    pass


def _safe_xml(text: str) -> ET.Element:
    """pom.xml ніколи не потребує DOCTYPE чи сутностей; їх відхиляємо (захист від XXE і
    «billion laughs» — навіть якщо файл підготував зловмисник)."""
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise UnsafeXml("pom.xml містить DOCTYPE або ENTITY — такий файл не розбираю")
    return ET.fromstring(text)  # noqa: S314 — DOCTYPE/ENTITY уже відхилено вище


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(el: ET.Element, name: str) -> ET.Element | None:
    return next((c for c in el if _local(c.tag) == name), None)


def _text(el: ET.Element | None, name: str) -> str:
    child = _child(el, name) if el is not None else None
    return (child.text or "").strip() if child is not None else ""


def parse_pom(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    root = _safe_xml(text)
    manifest = Manifest(path=rel, kind="pom.xml", ecosystem=Ecosystem.MAVEN, is_lock=False)
    props: dict[str, str] = {}
    props_el = _child(root, "properties")
    if props_el is not None:
        props = {_local(p.tag): (p.text or "").strip() for p in props_el}
    props["project.version"] = _text(root, "version") or _text(_child(root, "parent"), "version")
    props["project.groupId"] = _text(root, "groupId") or _text(_child(root, "parent"), "groupId")

    def resolve(value: str) -> str:
        for _ in range(5):  # вкладені ${a} → ${b} → значення; без нескінченних циклів
            new = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)
            if new == value:
                break
            value = new
        return value

    deps: list[Dependency] = []
    containers = [_child(root, "dependencies")]
    management = _child(root, "dependencyManagement")
    if management is not None:
        containers.append(_child(management, "dependencies"))
    for container in containers:
        if container is None:
            continue
        for dep_el in container:
            if _local(dep_el.tag) != "dependency":
                continue
            group = resolve(_text(dep_el, "groupId"))
            artifact = resolve(_text(dep_el, "artifactId"))
            version = resolve(_text(dep_el, "version"))
            scope = _text(dep_el, "scope")
            if not group or not artifact:
                continue
            name = f"{group}:{artifact}"
            exact = (
                version
                if version and not re.search(r"[\[\](),$]|LATEST|RELEASE|SNAPSHOT", version)
                else None
            )
            deps.append(
                Dependency(
                    Ecosystem.MAVEN,
                    name,
                    exact,
                    rel,
                    spec=version,
                    direct=True,
                    dev=scope in ("test", "provided"),
                    source="path" if scope == "system" else "registry",
                )
            )
            if version and exact is None:
                manifest.unpinned.append(name)
    for section in ("repositories", "pluginRepositories"):
        repos = _child(root, section)
        for repo in repos if repos is not None else []:
            url = _text(repo, "url")
            if url:
                manifest.registries.append(
                    RegistryRef(url=safe_url(resolve(url)) or url, manifest=rel, option="registry")
                )
    return manifest, deps


# --- Ruby -------------------------------------------------------------------------------------


def parse_gemfile_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    manifest = Manifest(path=rel, kind="Gemfile.lock", ecosystem=Ecosystem.RUBYGEMS, is_lock=True)
    deps: list[Dependency] = []
    section = ""
    remote = ""
    revision = ""
    checksums: dict[str, str] = {}
    direct: set[str] = set()
    pending: list[Dependency] = []
    for number, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith(" "):
            section = line.strip()
            remote, revision = "", ""
            continue
        stripped = line.strip()
        if section in ("GEM", "GIT", "PATH"):
            if stripped.startswith("remote:"):
                remote = stripped.split(":", 1)[1].strip()
                if section == "GEM":
                    manifest.registries.append(
                        RegistryRef(
                            url=safe_url(remote) or remote,
                            manifest=rel,
                            option="source",
                            line=number,
                        )
                    )
            elif stripped.startswith("revision:"):
                revision = stripped.split(":", 1)[1].strip()
            match = re.fullmatch(r" {4}([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
            if match:
                name, version = match.group(1), match.group(2).split("-")[0]
                if section == "PATH":
                    pending.append(
                        Dependency(Ecosystem.RUBYGEMS, name, None, rel, line=number, source="path")
                    )
                elif section == "GIT":
                    pending.append(
                        Dependency(
                            Ecosystem.RUBYGEMS,
                            name,
                            version,
                            rel,
                            line=number,
                            source="git",
                            source_url=safe_url(remote),
                            pinned_ref=bool(_SHA_RE.match(revision)),
                        )
                    )
                else:
                    pending.append(Dependency(Ecosystem.RUBYGEMS, name, version, rel, line=number))
        elif section == "DEPENDENCIES":
            name = re.split(r"[\s!(]", stripped, maxsplit=1)[0]
            if name:
                direct.add(name)
        elif section == "CHECKSUMS":
            match = re.fullmatch(r"([A-Za-z0-9_.-]+) \(([^)]+)\) sha256=([0-9a-f]{64})", stripped)
            if match:
                checksums[f"{match.group(1)} {match.group(2)}"] = match.group(3)
    for dep in pending:
        dep.direct = dep.name in direct if direct else None
        digest = checksums.get(f"{dep.name} {dep.version}")
        if digest:
            dep.hashes = [("sha256", digest)]
        deps.append(dep)
    return manifest, deps


def parse_gemfile(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    manifest = Manifest(path=rel, kind="Gemfile", ecosystem=Ecosystem.RUBYGEMS, is_lock=False)
    deps: list[Dependency] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        source = re.match(r"""source\s+['"]([^'"]+)['"]""", line)
        if source:
            manifest.registries.append(
                RegistryRef(
                    url=safe_url(source.group(1)) or "", manifest=rel, option="source", line=number
                )
            )
            continue
        gem = re.match(r"""gem\s+['"]([^'"]+)['"](.*)""", line)
        if gem:
            rest = gem.group(2)
            versions = re.findall(r"""['"]([^'"]*\d[^'"]*)['"]""", rest)
            git = re.search(r"""(?:git|github):\s*['"]([^'"]+)['"]""", rest)
            if git:
                ref = re.search(r"""ref:\s*['"]([0-9a-f]{40})['"]""", rest)
                deps.append(
                    Dependency(
                        Ecosystem.RUBYGEMS,
                        gem.group(1),
                        None,
                        rel,
                        line=number,
                        direct=True,
                        source="git",
                        source_url=safe_url(git.group(1)),
                        pinned_ref=ref is not None,
                    )
                )
                continue
            spec = ", ".join(versions)
            exact = (
                versions[0].strip().lstrip("= ").strip()
                if len(versions) == 1 and re.fullmatch(r"=?\s*\d[\w.]*", versions[0].strip())
                else None
            )
            deps.append(
                Dependency(
                    Ecosystem.RUBYGEMS,
                    gem.group(1),
                    exact,
                    rel,
                    spec=spec,
                    line=number,
                    direct=True,
                )
            )
    return manifest, deps


# --- PHP (Composer) ---------------------------------------------------------------------------


def _composer_version(version: str) -> str | None:
    if version.startswith("dev-") or version.endswith("-dev"):
        return None
    return version[1:] if re.match(r"v\d", version) else version


def parse_composer_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = json.loads(text)
    manifest = Manifest(path=rel, kind="composer.lock", ecosystem=Ecosystem.PACKAGIST, is_lock=True)
    deps: list[Dependency] = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        for pkg in data.get(section) or []:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            version = _composer_version(str(pkg.get("version", "")))
            source = pkg.get("source") or {}
            dist = pkg.get("dist") or {}
            dep = Dependency(Ecosystem.PACKAGIST, str(pkg["name"]), version, rel, dev=dev)
            if version is None and source.get("type") == "git":
                dep.source = "git"
                dep.source_url = safe_url(str(source.get("url", "")))
                dep.pinned_ref = bool(_SHA_RE.match(str(source.get("reference", ""))))
            if dist.get("shasum"):
                dep.hashes = [("sha1", str(dist["shasum"]))]
            url = str(dist.get("url", ""))
            if url.startswith("http://"):
                manifest.registries.append(
                    RegistryRef(url=safe_url(url) or url, manifest=rel, option="resolved")
                )
            deps.append(dep)
    return manifest, deps


def parse_composer_json(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = json.loads(text)
    manifest = Manifest(
        path=rel, kind="composer.json", ecosystem=Ecosystem.PACKAGIST, is_lock=False
    )
    deps: list[Dependency] = []
    for section, dev in (("require", False), ("require-dev", True)):
        for name, spec in (data.get(section) or {}).items():
            if "/" not in name:
                continue  # php, ext-json — платформа, а не пакети
            deps.append(
                Dependency(
                    Ecosystem.PACKAGIST, name, None, rel, spec=str(spec), direct=True, dev=dev
                )
            )
    repos = data.get("repositories") or []
    if isinstance(repos, dict):
        repos = list(repos.values())
    for repo in repos:
        if isinstance(repo, dict) and repo.get("url"):
            manifest.registries.append(
                RegistryRef(url=safe_url(str(repo["url"])) or "", manifest=rel, option="source")
            )
    config = data.get("config") or {}
    if isinstance(config, dict) and config.get("secure-http") is False:
        manifest.registries.append(
            RegistryRef(
                url="secure-http: false", manifest=rel, option="trusted-host", insecure_tls=True
            )
        )
    return manifest, deps
