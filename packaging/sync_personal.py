"""Оновлює дві статичні поставки, не читаючи локальні звіти чи профіль."""

from pathlib import Path
from shutil import copyfile

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src/varta/ui/static"
SITE = ROOT / "site"


def sync() -> None:
    (SITE / "personal").mkdir(exist_ok=True)
    for source in (STATIC / "personal").iterdir():
        if source.suffix in {".js", ".css"}:
            copyfile(source, SITE / "personal" / source.name)
    copyfile(SITE / "js/sample-data.js", STATIC / "sample-data.js")
    (SITE / "qr").mkdir(exist_ok=True)
    for name in ("read.js", "jsQR.js", "LICENSE"):
        copyfile(STATIC / "qr" / name, SITE / "qr" / name)


if __name__ == "__main__":
    sync()
