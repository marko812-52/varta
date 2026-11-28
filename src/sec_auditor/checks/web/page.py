"""Розбір головної сторінки — один раз на скан, спільний для кількох перевірок.

Нових запитів тут немає: беремо відповідь, яку вже отримали `https_root`/`http_root`.
Вміст сторінки — дані, а не інструкції: ми лише читаємо теги й атрибути.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Literal
from urllib.parse import urljoin, urlsplit

from sec_auditor.engine.context import CheckContext
from sec_auditor.net.http import HttpResponseData

ResourceKind = Literal["active", "passive", "form", "link"]

# Класифікація за специфікацією W3C Mixed Content:
# «активні» (blockable) — можуть змінити сторінку: скрипти, стилі, фрейми, плагіни;
# «пасивні» (upgradeable) — лише показуються: зображення, аудіо, відео.
_ACTIVE_TAGS = {"script": "src", "iframe": "src", "frame": "src", "embed": "src", "object": "data"}
_PASSIVE_TAGS = {"img": "src", "audio": "src", "video": "src", "source": "src"}
_ACTIVE_LINK_RELS = {"stylesheet", "preload", "modulepreload", "prefetch", "import"}


@dataclass
class Resource:
    tag: str  # script | link | iframe | img | form | a ...
    url: str  # абсолютна адреса
    kind: ResourceKind
    integrity: bool = False  # є атрибут integrity (SRI)
    rel: str = ""

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme


@dataclass
class PageInfo:
    response: HttpResponseData
    resources: list[Resource] = field(default_factory=list)
    generators: list[str] = field(default_factory=list)  # <meta name="generator">

    @property
    def url(self) -> str:
        return self.response.url

    @property
    def is_https(self) -> bool:
        return self.response.scheme == "https"

    def of_kind(self, *kinds: ResourceKind) -> list[Resource]:
        return [r for r in self.resources if r.kind in kinds]


class _Parser(HTMLParser):
    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.resources: list[Resource] = []
        self.generators: list[str] = []

    def _add(self, tag: str, value: str | None, kind: ResourceKind, **extra: object) -> None:
        value = (value or "").strip()
        if not value or value.startswith(("#", "javascript:", "data:", "mailto:", "tel:", "blob:")):
            return
        absolute = urljoin(self.base, value)
        if urlsplit(absolute).scheme in ("http", "https"):
            self.resources.append(Resource(tag, absolute, kind, **extra))  # type: ignore[arg-type]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): v or "" for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag == "meta" and a.get("name", "").lower() == "generator" and a.get("content"):
            self.generators.append(a["content"][:120])
        elif tag in _ACTIVE_TAGS:
            self._add(tag, a.get(_ACTIVE_TAGS[tag]), "active", integrity="integrity" in a)
        elif tag in _PASSIVE_TAGS:
            self._add(tag, a.get(_PASSIVE_TAGS[tag]), "passive")
        elif tag == "link":
            rels = set(a.get("rel", "").lower().split())
            active = rels & _ACTIVE_LINK_RELS
            self._add(
                tag,
                a.get("href"),
                "active" if active else "link",
                integrity="integrity" in a,
                rel=" ".join(sorted(rels)),
            )
        elif tag == "form":
            # Форма без action надсилається на ту саму адресу — це не змішаний вміст.
            if a.get("action"):
                self._add(tag, a["action"], "form")
        elif tag == "a":
            self._add(tag, a.get("href"), "link")


def parse_page(response: HttpResponseData) -> PageInfo:
    parser = _Parser(response.url)
    # HTMLParser терпимий до зламаної розмітки й не кидає винятків.
    parser.feed(response.text())
    parser.close()
    return PageInfo(response, parser.resources, parser.generators)


def is_html(response: HttpResponseData) -> bool:
    content_type = response.headers.get("content-type", "").lower()
    return "html" in content_type or (not content_type and response.body.lstrip()[:1] == b"<")


async def home_page(ctx: CheckContext) -> PageInfo | None:
    """Головна сторінка (перша незалежна відповідь) — розібрана один раз на ціль."""

    async def load() -> PageInfo | None:
        observations = await ctx.page_observations()
        if not observations or not is_html(observations[0]):
            return None
        return parse_page(observations[0])

    return await ctx.scan.cached("page:home", load)


def is_third_party(ctx: CheckContext, resource: Resource) -> bool:
    """Ресурс з іншого хоста, ніж ціль (і її варіант з www). Сторонні ресурси ми не завантажуємо."""
    return not ctx.scan.scope.allows_host(resource.host)
