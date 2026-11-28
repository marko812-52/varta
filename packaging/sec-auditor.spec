# PyInstaller: застосунок sec-auditor без консолі (подвійне клацання → інтерфейс у браузері).
#
#   uv sync --extra desktop
#   uv run pyinstaller packaging/sec-auditor.spec --noconfirm
#
# Результат у dist/: Windows і Linux — один файл `sec-auditor(.exe)`, macOS — `sec-auditor.app`
# (на macOS PyInstaller радить теку, а не один файл, тож там onedir + BUNDLE).
# Файли НЕ підписані: підпис коду коштує грошей, тож Windows SmartScreen і macOS Gatekeeper
# попереджатимуть під час першого запуску — у README пояснено, як перевірити SHA-256.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

from sec_auditor.icon import save_icons

ROOT = Path(SPECPATH).parent  # noqa: F821 — SPECPATH задає PyInstaller
BUILD = Path(globals().get("workpath", ROOT / "build" / "pyinstaller"))
icons = save_icons(BUILD / "icons")  # іконку малюємо кодом — у репозиторії немає .ico
icon = str(icons["ico"] if sys.platform == "win32" else icons["png"])

datas = (
    collect_data_files("sec_auditor")  # ui/static, YAML-каталог знахідок, шаблони звіту
    + collect_data_files("certifi")  # корені довіри для перевірки TLS
)
hiddenimports = (
    collect_submodules("sec_auditor")  # перевірки підключаються через builtin.py
    + collect_submodules("uvicorn")  # uvicorn обирає протоколи й цикл подій за рядками
    + collect_submodules("dns")  # dnspython вантажить типи записів динамічно
    + collect_submodules("pystray")  # бекенд трею вибирається під час запуску
)

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "launcher.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "pytest", "mypy", "ruff", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821

if sys.platform == "darwin":
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="sec-auditor",
        console=False,
        upx=False,
        icon=icon,
    )
    coll = COLLECT(exe, a.binaries, a.datas, name="sec-auditor", upx=False)  # noqa: F821
    app = BUNDLE(  # noqa: F821
        coll,
        name="sec-auditor.app",
        icon=icon,
        bundle_identifier="io.github.sec-auditor",
        # Лише іконка в рядку меню, без значка в Dock: програма живе в треї.
        info_plist={"LSUIElement": True, "NSHighResolutionCapable": True},
    )
else:
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="sec-auditor",
        console=False,  # без чорного вікна терміналу
        upx=False,  # UPX часто дає хибні спрацювання антивірусів
        icon=icon,
    )
