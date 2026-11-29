"""Позиціонування проєкту — однакове скрізь і без неперевірних тверджень (уточнення до ТЗ)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from varta import __doc__ as package_doc
from varta.cli import app

ROOT = Path(__file__).resolve().parents[1]
# Без «комп'ютери»: аудит локального ПК лише заплановано (етап 7), а не готова функція.
TAGLINE = "аудитор безпеки: сайти, код, домен і пошта"
# Тексти, які бачать люди: інтерфейс, документація, розмова, каталог знахідок.
USER_FACING = [
    ROOT / "README.md",
    ROOT / "ETHICS.md",
    ROOT / "METHODOLOGY.md",
    ROOT / "src/varta/ui/static/index.html",
    ROOT / "src/varta/ui/static/app.js",
    ROOT / "src/varta/ui/static/pair.html",
    ROOT / "src/varta/ui/static/pair.js",
    ROOT / "src/varta/desktop.py",
    ROOT / "SECURITY.md",
    ROOT / "Dockerfile",
    ROOT / "src/varta/nlp/dialog.py",
    *sorted((ROOT / "src/varta/knowledge/findings").glob("*.yaml")),
    # Сторінка проєкту для Cloudflare Pages
    ROOT / "site/index.html",
    ROOT / "site/404.html",
    ROOT / "site/js/status.js",
    ROOT / "site/js/main.js",
]


def test_tagline_is_the_same_everywhere() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert TAGLINE in meta["project"]["description"]
    assert TAGLINE in (ROOT / "README.md").read_text(encoding="utf-8")
    assert TAGLINE in (ROOT / "src/varta/ui/static/index.html").read_text(encoding="utf-8")
    assert TAGLINE in (ROOT / "site/index.html").read_text(encoding="utf-8")
    assert package_doc is not None and TAGLINE in package_doc
    assert app.info.help is not None and TAGLINE in app.info.help


@pytest.mark.parametrize("path", USER_FACING, ids=lambda p: p.name)
def test_never_called_an_antivirus(path: Path) -> None:
    """Слово «антивірус» допустиме лише в запереченні («не називається антивірусом»)."""
    text = path.read_text(encoding="utf-8")
    for match in re.finditer(r"антивірус\w*|antivirus", text, re.I):
        before = text[max(0, match.start() - 60) : match.start()].lower()
        negation = r"\bне\b|\bнемає\b|\bnot\b|\bбез\b"
        assert re.search(negation, before), (path.name, text[match.start() - 60 : match.end()])


@pytest.mark.parametrize("path", USER_FACING, ids=lambda p: p.name)
def test_no_unverifiable_comparisons(path: Path) -> None:
    text = path.read_text(encoding="utf-8").lower()
    forbidden = (
        "краще за антивірус",
        "краще за конкурент",
        "замінює антивірус",
        "найкращий аудитор",
    )
    for phrase in forbidden:
        if phrase in text:
            # Допустимо лише в правилі, що такі фрази заборонені.
            assert "без опублікованих" in text, (path.name, phrase)
