"""Розбір файлів залежностей Python: requirements.txt, Pipfile(.lock), poetry.lock, uv.lock,
pyproject.toml. Усе — як текст; pip/poetry/uv не запускаються.
"""

from __future__ import annotations

import json
import re
import tomllib
from datetime import datetime
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from sec_auditor.code.inventory import (
    Dependency,
    Ecosystem,
    Manifest,
    RegistryRef,
    safe_url,
)

PY = Ecosystem.PYPI
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _exact_version(specifier: str) -> str | None:
    """`==1.2.3` → `1.2.3`; усе інше (`>=1`, `==1.*`, `~=1.2`) — не точна версія."""
    spec = specifier.strip()
    match = re.fullmatch(r"===?\s*([A-Za-z0-9_.!+-]+)", spec)
    if match and "*" not in match.group(1):
        return match.group(1)
    return None


def _vcs_info(url: str) -> tuple[str, bool]:
    """('git' | 'url', чи закріплено конкретний коміт)."""
    lowered = url.lower()
    if lowered.startswith(("git+", "hg+", "svn+", "bzr+")) or lowered.endswith(".git"):
        ref = url.split("@")[-1].split("#")[0] if "@" in url.split("://", 1)[-1] else ""
        return "git", bool(_SHA_RE.match(ref))
    return "url", True  # архів за адресою: «закріплено» лише хешем, перевіряється окремо


# --- requirements.txt ---------------------------------------------------------------


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Склеює рядки з `\\` у кінці; повертає (номер першого рядка, текст без коментаря)."""
    result: list[tuple[int, str]] = []
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw)  # коментар pip: # на початку або після пробілу
        if not buffer:
            start = number
        if line.rstrip().endswith("\\"):
            buffer += line.rstrip()[:-1] + " "
            continue
        buffer += line
        if buffer.strip():
            result.append((start, buffer.strip()))
        buffer = ""
    if buffer.strip():
        result.append((start, buffer.strip()))
    return result


def parse_requirements(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    manifest = Manifest(path=rel, kind="requirements.txt", ecosystem=PY, is_lock=False)
    deps: list[Dependency] = []
    for number, line in _logical_lines(text):
        tokens = line.split()
        head = tokens[0]
        # Глобальні параметри pip.
        option_value = None
        for opt in (
            "-i",
            "--index-url",
            "--extra-index-url",
            "--trusted-host",
            "-f",
            "--find-links",
        ):
            if head == opt and len(tokens) > 1:
                option_value = (opt, tokens[1])
            elif head.startswith(f"{opt}="):
                option_value = (opt, head.split("=", 1)[1])
        if option_value is not None:
            opt, value = option_value
            name = {
                "-i": "index-url",
                "--index-url": "index-url",
                "--extra-index-url": "extra-index-url",
                "--trusted-host": "trusted-host",
                "-f": "find-links",
                "--find-links": "find-links",
            }[opt]
            url = value if name != "trusted-host" else f"//{value}"
            manifest.registries.append(
                RegistryRef(
                    url=safe_url(url) or value,
                    manifest=rel,
                    option=name,
                    line=number,
                    insecure_tls=name == "trusted-host",
                )
            )
            continue
        if head in ("-r", "--requirement", "-c", "--constraint") or head.startswith(
            ("-r", "--requirement=", "-c", "--constraint=", "--")
        ):
            continue  # інші файли розбираються окремо; решта параметрів на склад не впливає
        editable = head in ("-e", "--editable")
        if editable:
            tokens = tokens[1:]
        if not tokens:
            continue
        req_part = " ".join(t for t in tokens if not t.startswith("--"))
        hashes = [
            tuple(t.split("=", 1)[1].split(":", 1))
            for t in tokens
            if t.startswith("--hash=") and ":" in t
        ]
        if hashes:
            manifest.has_hash_mode = True
        dep = _requirement_dep(req_part, rel, number, editable)
        if dep is None:
            continue
        dep.hashes = [(alg, value) for alg, value in hashes]
        deps.append(dep)
        if dep.source == "registry" and not dep.version:
            manifest.unpinned.append(dep.name)
    if manifest.has_hash_mode:
        manifest.unhashed = sum(1 for d in deps if d.source == "registry" and not d.hashes)
    return manifest, deps


def _name_from_url(text: str) -> str:
    """Назва пакета з прямої адреси — ЛИШЕ з останнього сегмента шляху, без `?параметрів`,
    `#фрагмента` і `логін:пароль@хост` (там буває токен доступу до приватного сховища)."""
    from urllib.parse import urlsplit

    raw = text.split("+", 1)[1] if re.match(r"^(git|hg|svn|bzr)\+", text, re.I) else text
    try:
        path = urlsplit(raw).path if "://" in raw else raw.split("?", 1)[0].split("#", 1)[0]
    except ValueError:
        return "<адреса>"
    name = path.rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9_.+-]", "", name)[:100] or "<адреса>"


def _requirement_dep(text: str, rel: str, line: int, editable: bool) -> Dependency | None:
    text = text.strip()
    lowered = text.lower()
    # Пряма адреса без імені: git+https://…#egg=name, https://…/pkg.whl, ./local
    if re.match(r"^(git|hg|svn|bzr)\+|^https?://|^file:", lowered) or text.startswith((".", "/")):
        egg = re.search(r"#egg=([A-Za-z0-9_.-]+)", text)
        name = egg.group(1) if egg else _name_from_url(text)
        if (
            text.startswith((".", "/"))
            or lowered.startswith("file:")
            or (editable and "://" not in text)
        ):
            return Dependency(PY, name, None, rel, spec=text, line=line, direct=True, source="path")
        source, pinned = _vcs_info(text)
        return Dependency(
            PY,
            name,
            None,
            rel,
            spec="",
            line=line,
            direct=True,
            source=source,
            source_url=safe_url(text.split("#")[0]),
            pinned_ref=pinned,
        )
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None
    if req.url:
        source, pinned = _vcs_info(req.url)
        if req.url.lower().startswith("file:"):
            source = "path"
        return Dependency(
            PY,
            req.name,
            None,
            rel,
            line=line,
            direct=True,
            source=source,
            source_url=safe_url(req.url),
            pinned_ref=pinned,
        )
    spec = str(req.specifier)
    return Dependency(PY, req.name, _exact_version(spec), rel, spec=spec, line=line, direct=True)


# --- Pipfile / Pipfile.lock --------------------------------------------------------------


def parse_pipfile_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = json.loads(text)
    manifest = Manifest(path=rel, kind="Pipfile.lock", ecosystem=PY, is_lock=True)
    for source in data.get("_meta", {}).get("sources", []) or []:
        if isinstance(source, dict) and source.get("url"):
            manifest.registries.append(
                RegistryRef(
                    url=safe_url(str(source["url"])) or "",
                    manifest=rel,
                    option="source",
                    insecure_tls=source.get("verify_ssl") is False,
                )
            )
    deps: list[Dependency] = []
    for section, dev in (("default", False), ("develop", True)):
        for name, entry in (data.get(section) or {}).items():
            if not isinstance(entry, dict):
                continue
            hashes = [tuple(h.split(":", 1)) for h in entry.get("hashes", []) if ":" in h]
            if "git" in entry:
                ref = str(entry.get("ref", ""))
                deps.append(
                    Dependency(
                        PY,
                        name,
                        None,
                        rel,
                        dev=dev,
                        source="git",
                        source_url=safe_url(str(entry["git"])),
                        pinned_ref=bool(_SHA_RE.match(ref)),
                    )
                )
                continue
            if "path" in entry or "file" in entry:
                deps.append(Dependency(PY, name, None, rel, dev=dev, source="path"))
                continue
            version = _exact_version(str(entry.get("version", "")))
            dep = Dependency(PY, name, version, rel, spec=str(entry.get("version", "")), dev=dev)
            dep.hashes = [(a, v) for a, v in hashes]
            if not hashes:
                manifest.unhashed += 1
            deps.append(dep)
    return manifest, deps


def parse_pipfile(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="Pipfile", ecosystem=PY, is_lock=False)
    for source in data.get("source", []) or []:
        if isinstance(source, dict) and source.get("url"):
            manifest.registries.append(
                RegistryRef(
                    url=safe_url(str(source["url"])) or "",
                    manifest=rel,
                    option="source",
                    insecure_tls=source.get("verify_ssl") is False,
                )
            )
    deps: list[Dependency] = []
    for section, dev in (("packages", False), ("dev-packages", True)):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, dict):
                if "git" in spec:
                    ref = str(spec.get("ref", ""))
                    deps.append(
                        Dependency(
                            PY,
                            name,
                            None,
                            rel,
                            direct=True,
                            dev=dev,
                            source="git",
                            source_url=safe_url(str(spec["git"])),
                            pinned_ref=bool(_SHA_RE.match(ref)),
                        )
                    )
                    continue
                spec = str(spec.get("version", "*"))
            spec = str(spec)
            version = _exact_version(spec)
            deps.append(Dependency(PY, name, version, rel, spec=spec, direct=True, dev=dev))
            if version is None:
                manifest.unpinned.append(name)
    return manifest, deps


# --- poetry.lock / uv.lock / pyproject.toml ------------------------------------------------


def _hash_pairs(items: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for item in items or []:
        value = item.get("hash") if isinstance(item, dict) else None
        if isinstance(value, str) and ":" in value:
            alg, digest = value.split(":", 1)
            pairs.append((alg, digest))
    return pairs


def parse_poetry_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="poetry.lock", ecosystem=PY, is_lock=True)
    old_files = (data.get("metadata") or {}).get("files") or {}  # Poetry 1.0–1.4
    deps: list[Dependency] = []
    for pkg in data.get("package", []) or []:
        name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
        if not name:
            continue
        source = pkg.get("source") or {}
        kind = str(source.get("type", ""))
        dev = pkg.get("category") == "dev" or (
            "groups" in pkg and "main" not in (pkg.get("groups") or [])
        )
        if kind in ("directory", "file"):
            deps.append(Dependency(PY, name, version, rel, dev=dev, source="path"))
            continue
        if kind == "git":
            resolved = str(source.get("resolved_reference") or source.get("reference") or "")
            deps.append(
                Dependency(
                    PY,
                    name,
                    version,
                    rel,
                    dev=dev,
                    source="git",
                    source_url=safe_url(str(source.get("url", ""))),
                    pinned_ref=bool(_SHA_RE.match(resolved)),
                )
            )
            continue
        dep = Dependency(PY, name, version, rel, dev=dev)
        dep.hashes = _hash_pairs(pkg.get("files")) or _hash_pairs(old_files.get(name))
        if kind == "url":
            dep.source, dep.source_url = "url", safe_url(str(source.get("url", "")))
        elif kind == "legacy" and source.get("url"):
            manifest.registries.append(
                RegistryRef(url=safe_url(str(source["url"])) or "", manifest=rel, option="source")
            )
        if not dep.hashes:
            manifest.unhashed += 1
        deps.append(dep)
    return manifest, deps


def _upload_time(pkg: dict[str, Any]) -> datetime | None:
    stamps: list[str] = []
    sdist = pkg.get("sdist")
    if isinstance(sdist, dict) and isinstance(sdist.get("upload-time"), str):
        stamps.append(sdist["upload-time"])
    for wheel in pkg.get("wheels") or []:
        if isinstance(wheel, dict) and isinstance(wheel.get("upload-time"), str):
            stamps.append(wheel["upload-time"])
    parsed = []
    for stamp in stamps:
        try:
            parsed.append(datetime.fromisoformat(stamp.replace("Z", "+00:00")))
        except ValueError:
            continue
    return min(parsed) if parsed else None


def parse_uv_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="uv.lock", ecosystem=PY, is_lock=True)
    registries: set[str] = set()
    deps: list[Dependency] = []
    for pkg in data.get("package", []) or []:
        name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
        source = pkg.get("source") or {}
        if not name or any(k in source for k in ("editable", "virtual", "path", "directory")):
            continue  # сам проєкт або локальні пакети — не із зовнішнього реєстру
        if "git" in source:
            url = str(source["git"])
            commit = url.rsplit("#", 1)[-1] if "#" in url else ""
            deps.append(
                Dependency(
                    PY,
                    name,
                    version,
                    rel,
                    source="git",
                    source_url=safe_url(url),
                    pinned_ref=bool(_SHA_RE.match(commit)),
                )
            )
            continue
        dep = Dependency(PY, name, version or None, rel, published=_upload_time(pkg))
        sdist = pkg.get("sdist")
        dep.hashes = _hash_pairs([sdist] if isinstance(sdist, dict) else []) + _hash_pairs(
            pkg.get("wheels")
        )
        if "url" in source:
            dep.source, dep.source_url = "url", safe_url(str(source["url"]))
        if "registry" in source:
            registries.add(str(source["registry"]))
        if not dep.hashes:
            manifest.unhashed += 1
        deps.append(dep)
    for url in sorted(registries):
        manifest.registries.append(
            RegistryRef(url=safe_url(url) or url, manifest=rel, option="registry")
        )
    return manifest, deps


def parse_pyproject(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    """pyproject.toml — маніфест (діапазони версій); точні версії беремо з lock-файлу."""
    data = tomllib.loads(text)
    manifest = Manifest(path=rel, kind="pyproject.toml", ecosystem=PY, is_lock=False)
    deps: list[Dependency] = []
    project = data.get("project") or {}
    specs: list[tuple[str, bool]] = [(str(s), False) for s in project.get("dependencies") or []]
    for group in (project.get("optional-dependencies") or {}).values():
        specs += [(str(s), False) for s in group or []]
    for group in (data.get("dependency-groups") or {}).values():
        specs += [(str(s), True) for s in group or [] if isinstance(s, str)]
    for spec, dev in specs:
        dep = _requirement_dep(spec, rel, 0, editable=False)
        if dep is not None:
            dep.line, dep.dev = None, dev
            deps.append(dep)
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for section, dev in (("dependencies", False), ("dev-dependencies", True)):
        for name, spec in (poetry.get(section) or {}).items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict):
                if "git" in spec:
                    rev = str(spec.get("rev", ""))
                    deps.append(
                        Dependency(
                            PY,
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
                spec = spec.get("version", "*")
            deps.append(Dependency(PY, name, None, rel, spec=str(spec), direct=True, dev=dev))
    tool = data.get("tool") or {}
    indexes = list((tool.get("uv") or {}).get("index") or []) + list(poetry.get("source") or [])
    for index in indexes:
        if isinstance(index, dict) and index.get("url"):
            manifest.registries.append(
                RegistryRef(url=safe_url(str(index["url"])) or "", manifest=rel, option="source")
            )
    return manifest, deps
