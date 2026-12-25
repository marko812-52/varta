"""Розбір файлів залежностей JavaScript: package.json, package-lock.json (v1–v3), yarn.lock
(v1 і Berry), pnpm-lock.yaml (v5–v9), .npmrc. npm/yarn/pnpm не запускаються.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from varta.code import safe_yaml
from varta.code.inventory import Dependency, Ecosystem, Manifest, RegistryRef, safe_url

NPM = Ecosystem.NPM
# Скрипти npm, які виконуються самі під час `npm install` (https://docs.npmjs.com/cli/using-npm/scripts).
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
_SHA_RE = re.compile(r"[0-9a-f]{40}")


def integrity_to_hash(integrity: str | None) -> list[tuple[str, str]]:
    """`sha512-<base64>` (Subresource Integrity) → [("sha512", hex)] — так хеш іде в SBOM."""
    pairs: list[tuple[str, str]] = []
    for part in (integrity or "").split():
        alg, _, b64 = part.partition("-")
        if alg in ("sha1", "sha256", "sha384", "sha512") and b64:
            try:
                pairs.append((alg, base64.b64decode(b64, validate=False).hex()))
            except ValueError:
                continue
    return pairs


def _spec_source(spec: str) -> tuple[str, str | None, bool]:
    """Звідки береться пакет за записом у package.json: (source, url, закріплено коміт?)."""
    s = spec.strip()
    lowered = s.lower()
    if lowered.startswith(("file:", "link:", "workspace:", "portal:")) or s.startswith(
        (".", "/", "~/")
    ):
        return "path", None, True
    if lowered.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:")) or (
        re.fullmatch(r"[\w.-]+/[\w.-]+(#.+)?", s) is not None
    ):
        ref = s.rsplit("#", 1)[1] if "#" in s else ""
        return (
            "git",
            safe_url(s.split("#")[0]) if "://" in s else s.split("#")[0],
            bool(_SHA_RE.fullmatch(ref)),
        )
    if lowered.startswith(("http://", "https://")):
        return "url", safe_url(s), True
    return "registry", None, True


def parse_package_json(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = json.loads(text)
    manifest = Manifest(path=rel, kind="package.json", ecosystem=NPM, is_lock=False)
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        manifest.install_scripts = {
            k: str(v) for k, v in scripts.items() if k in INSTALL_SCRIPTS and v
        }
    publish = data.get("publishConfig") or {}
    if isinstance(publish, dict) and publish.get("registry"):
        manifest.registries.append(
            RegistryRef(
                url=safe_url(str(publish["registry"])) or "", manifest=rel, option="registry"
            )
        )
    deps: list[Dependency] = []
    for section, dev in (
        ("dependencies", False),
        ("optionalDependencies", False),
        ("peerDependencies", False),
        ("devDependencies", True),
    ):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            source, url, pinned = _spec_source(spec)
            # Peer описує сумісність з оточенням. Фактичну версію беремо лише з lock.
            exact = (
                spec
                if section != "peerDependencies"
                and re.fullmatch(r"v?\d+\.\d+\.\d+(-[\w.]+)?", spec)
                else None
            )
            deps.append(
                Dependency(
                    NPM,
                    name,
                    exact.lstrip("v") if exact else None,
                    rel,
                    spec=spec,
                    direct=True,
                    dev=dev,
                    source=source,
                    source_url=url,
                    pinned_ref=pinned,
                )
            )
    return manifest, deps


def _name_from_lock_path(path: str) -> str:
    """`node_modules/a/node_modules/@s/b` → `@s/b`."""
    tail = path.rsplit("node_modules/", 1)[-1]
    return tail


def parse_package_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = json.loads(text)
    kind = "npm-shrinkwrap.json" if rel.endswith("npm-shrinkwrap.json") else "package-lock.json"
    manifest = Manifest(path=rel, kind=kind, ecosystem=NPM, is_lock=True)
    deps: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 і 3
        root = packages.get("") or {}
        direct = {
            name
            for section in (
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            )
            for name in (root.get(section) or {})
        }
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict) or entry.get("link"):
                continue
            if "node_modules/" not in path:
                continue  # пакети робочих просторів (workspaces) — частина самого проєкту
            name = str(entry.get("name") or _name_from_lock_path(path))
            deps.append(
                _lock_dep(
                    name, entry, rel, direct=name in direct and path.count("node_modules/") == 1
                )
            )
    else:  # lockfileVersion 1: вкладені "dependencies"

        def walk(tree: dict[str, Any], depth: int) -> None:
            for name, entry in tree.items():
                if isinstance(entry, dict):
                    deps.append(_lock_dep(name, entry, rel, direct=None))
                    walk(entry.get("dependencies") or {}, depth + 1)

        walk(data.get("dependencies") or {}, 0)
    manifest.unhashed = sum(
        1 for d in deps if d.source == "registry" and not d.hashes and d.version
    )
    for dep in deps:
        if dep.source_url and dep.source_url.startswith("http://"):
            manifest.registries.append(
                RegistryRef(url=dep.source_url.split("/-/")[0], manifest=rel, option="resolved")
            )
    return manifest, deps


def _lock_dep(name: str, entry: dict[str, Any], rel: str, *, direct: bool | None) -> Dependency:
    version = str(entry.get("version", "")) or None
    resolved = str(entry.get("resolved", "")) or None
    dev = bool(entry.get("dev") or entry.get("devOptional"))
    source = "registry"
    pinned = True
    if version and (version.startswith(("git", "github:")) or "://" in version):
        # Git-залежність: у lock-файлі «версія» — це адреса з комітом після #.
        source = "git"
        resolved = resolved or version
        pinned = bool(_SHA_RE.search(version.rsplit("#", 1)[-1]))
        version = None
    elif version and version.startswith("file:"):
        source, version = "path", None
    elif resolved and resolved.startswith(("git+", "git:")):
        source = "git"
        pinned = bool(_SHA_RE.search(resolved.rsplit("#", 1)[-1]))
    dep = Dependency(
        NPM,
        name,
        version,
        rel,
        direct=direct,
        dev=dev,
        source=source,
        source_url=safe_url(resolved) if resolved and "://" in resolved else resolved,
        pinned_ref=pinned,
        hashes=integrity_to_hash(entry.get("integrity")),
        install_script=bool(entry.get("hasInstallScript")),
        deprecated=str(entry["deprecated"]) if entry.get("deprecated") else None,
    )
    return dep


# --- yarn.lock -----------------------------------------------------------------------


def _split_spec(spec: str) -> tuple[str, str]:
    """`@babel/core@^7.0.0` → (`@babel/core`, `^7.0.0`); `lodash@npm:^4` → (`lodash`, `npm:^4`)."""
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    if at == -1:
        return spec, ""
    return spec[:at], spec[at + 1 :]


def parse_yarn_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    manifest = Manifest(path=rel, kind="yarn.lock", ecosystem=NPM, is_lock=True)
    if "__metadata:" in text:  # Yarn 2+ (Berry) — це звичайний YAML
        return manifest, _parse_yarn_berry(text, rel, manifest)
    deps: list[Dependency] = []
    current: dict[str, Any] | None = None
    entries: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            specs = [s.strip() for s in line.rstrip()[:-1].split(",")]
            current = {"specs": specs, "line": number}
            entries.append(current)
        elif current is not None and line.startswith("  ") and not line.startswith("    "):
            key, _, value = line.strip().partition(" ")
            current[key] = value.strip().strip('"')
    for entry in entries:
        name, spec = _split_spec(entry["specs"][0])
        version = entry.get("version") or None
        resolved = entry.get("resolved")
        source, url, pinned = (
            _spec_source(spec.removeprefix("npm:")) if spec else ("registry", None, True)
        )
        if (resolved and resolved.startswith(("git+", "git:"))) or "codeload.github.com" in (
            resolved or ""
        ):
            source, pinned = "git", bool(_SHA_RE.search(resolved or ""))
        dep = Dependency(
            NPM,
            name,
            version if source == "registry" else None,
            rel,
            spec=spec,
            line=entry["line"],
            source=source,
            source_url=safe_url(resolved) if resolved else url,
            pinned_ref=pinned,
            hashes=integrity_to_hash(entry.get("integrity")),
        )
        deps.append(dep)
        if dep.source_url and dep.source_url.startswith("http://"):
            manifest.registries.append(
                RegistryRef(url=dep.source_url.split("/-/")[0], manifest=rel, option="resolved")
            )
    manifest.unhashed = sum(1 for d in deps if d.source == "registry" and not d.hashes)
    return manifest, deps


def _parse_yarn_berry(text: str, rel: str, manifest: Manifest) -> list[Dependency]:
    data = safe_yaml.load(text) or {}
    deps: list[Dependency] = []
    for key, entry in data.items():
        if key == "__metadata" or not isinstance(entry, dict):
            continue
        resolution = str(entry.get("resolution", ""))
        name, ref = _split_spec(resolution or str(key).split(",")[0])
        if ref.startswith(("workspace:", "link:", "portal:", "file:", "patch:")):
            continue
        version = str(entry.get("version", "")) or None
        source = "registry" if ref.startswith("npm:") else "git" if "git" in ref else "url"
        dep = Dependency(
            NPM,
            name,
            version if source == "registry" else None,
            rel,
            source=source,
            pinned_ref=bool(_SHA_RE.search(ref)) if source == "git" else True,
        )
        checksum = entry.get("checksum")
        if checksum:
            dep.hashes = [("sha512", str(checksum).split("/")[-1])]  # Berry: «10c0/<hex>»
        else:
            manifest.unhashed += 1 if source == "registry" else 0
        deps.append(dep)
    return deps


# --- pnpm-lock.yaml ------------------------------------------------------------------


def _pnpm_key(key: str) -> tuple[str, str] | None:
    """Ключ пакета pnpm різних версій формату → (назва, версія)."""
    key = key.lstrip("/")
    key = re.sub(r"\(.*$", "", key)  # v6+: «(peer@1.0.0)» після версії
    at = key.find("@", 1)
    if at != -1 and re.match(r"\d", key[at + 1 :]):
        return key[:at], key[at + 1 :].split("_")[0]
    if "/" in key:  # v5: /name/1.2.3 або /@scope/name/1.2.3_peer@1
        name, _, version = key.rpartition("/")
        if re.match(r"\d", version):
            return name, version.split("_")[0]
    return None


def parse_pnpm_lock(text: str, rel: str) -> tuple[Manifest, list[Dependency]]:
    data = safe_yaml.load(text) or {}
    manifest = Manifest(path=rel, kind="pnpm-lock.yaml", ecosystem=NPM, is_lock=True)
    snapshots = data.get("snapshots") or {}
    deps: list[Dependency] = []
    for key, entry in (data.get("packages") or {}).items():
        parsed = _pnpm_key(str(key))
        entry = entry if isinstance(entry, dict) else {}
        resolution = entry.get("resolution") or {}
        if parsed is None:
            if isinstance(resolution, dict) and (
                resolution.get("repo") or resolution.get("tarball")
            ):
                name = str(entry.get("name") or key)
                deps.append(
                    Dependency(
                        NPM,
                        name,
                        None,
                        rel,
                        source="git" if resolution.get("repo") else "url",
                        source_url=safe_url(
                            str(resolution.get("repo") or resolution.get("tarball"))
                        ),
                        pinned_ref=bool(_SHA_RE.fullmatch(str(resolution.get("commit", "")))),
                    )
                )
            continue
        name, version = parsed
        snap = snapshots.get(key) if isinstance(snapshots, dict) else None
        dep = Dependency(
            NPM,
            name,
            version,
            rel,
            dev=bool(entry.get("dev")),
            hashes=integrity_to_hash(
                resolution.get("integrity") if isinstance(resolution, dict) else None
            ),
            install_script=bool(entry.get("requiresBuild") or (snap or {}).get("requiresBuild")),
            deprecated=str(entry["deprecated"]) if entry.get("deprecated") else None,
        )
        if not dep.hashes:
            manifest.unhashed += 1
        deps.append(dep)
    return manifest, deps


# --- .npmrc / .yarnrc.yml ----------------------------------------------------------------


def parse_npmrc(text: str, rel: str) -> Manifest:
    """Налаштування реєстру npm. Рядки з `_authToken`/`_password` тут лише пропускаються —
    їх як секрети знаходить окрема перевірка (без значень)."""
    manifest = Manifest(path=rel, kind=".npmrc", ecosystem=NPM, is_lock=False)
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith((";", "#")) or "=" not in line:
            continue
        key, _, value = (p.strip() for p in line.partition("="))
        if key == "registry" or key.endswith(":registry"):
            manifest.registries.append(
                RegistryRef(
                    url=safe_url(value) or value, manifest=rel, option="registry", line=number
                )
            )
        elif key == "strict-ssl" and value.lower() == "false":
            manifest.registries.append(
                RegistryRef(
                    url="strict-ssl=false",
                    manifest=rel,
                    option="trusted-host",
                    line=number,
                    insecure_tls=True,
                )
            )
    return manifest


def parse_yarnrc(text: str, rel: str) -> Manifest:
    manifest = Manifest(path=rel, kind=".yarnrc.yml", ecosystem=NPM, is_lock=False)
    data = safe_yaml.load(text) or {}
    if isinstance(data, dict):
        server = data.get("npmRegistryServer")
        if server:
            manifest.registries.append(
                RegistryRef(url=safe_url(str(server)) or "", manifest=rel, option="registry")
            )
        if data.get("enableStrictSsl") is False:
            manifest.registries.append(
                RegistryRef(
                    url="enableStrictSsl: false",
                    manifest=rel,
                    option="trusted-host",
                    insecure_tls=True,
                )
            )
    return manifest
