"""`uv run python -m lab.code_project` — навчальний проєкт для перевірки коду (етап 5).

Створює папку `lab/code-project/` (вона в .gitignore) з:
* старими версіями пакетів із відомими вразливостями (Python, npm, Go, Maven);
* «поганими звичками» залежностей: без lock-файлу, без хешів, HTTP-реєстр, extra-index-url,
  git-гілка замість коміту, скрипти встановлення, застарілий пакет;
* СИНТЕТИЧНИМИ секретами, згенерованими щойно, випадково. Справжніх ключів тут немає й бути
  не може; у самому цьому файлі немає жодного рядка, схожого на секрет: префікси склеюються з
  частин під час запуску. Тому GitHub push protection і сканери секретів не блокують пуш;
* історією git: секрет і файл .env закомічено, а потім «видалено» — у історії вони лишаються;
* пастками: рядками, схожими на секрети, які інструмент НЕ має показувати.

    uv run python -m lab.code_project                   # створити (або перестворити) проєкт
    uv run audit code lab/code-project --offline        # без мережі (вразливості — зі знімка)
    uv run audit code lab/code-project --online         # з OSV.dev (спитає згоду)

Ключ відповідей — у lab/README.md, розділ «Залежності й секрети».
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path

from sec_auditor.code.secrets import base62

DEFAULT_DIR = Path(__file__).resolve().parent / "code-project"
_ALNUM = string.ascii_letters + string.digits


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


@dataclass(frozen=True)
class Synthetic:
    """Синтетичні «секрети» одного запуску. Значення живуть лише в пам'яті й у файлах проєкту."""

    github_ok: str  # правильна контрольна сума → «Підтверджено»
    github_bad: str  # схожий формат, але неправильна сума → «Виявлено», низька впевненість
    aws_id: str
    aws_secret: str
    aws_doc_example: str  # приклад із документації AWS — пастка
    stripe_test: str
    slack_webhook: str
    db_password: str
    generic_secret: str
    history_token: str  # лише в історії git
    env_secret: str
    test_aws_id: str  # лише в tests/ → рівень Low
    private_key_body: str


def github_token(body: str | None = None) -> str:
    """Токен формату GitHub (ghp_ + 30 символів + CRC32 у base62). Синтетичний, ніде не дійсний."""
    body = body or _rand(_ALNUM, 30)
    return "gh" + "p_" + body + base62(zlib.crc32(body.encode("ascii")))


def make_synthetic() -> Synthetic:
    good = github_token()
    bad = good[:-1] + ("A" if good[-1] != "A" else "B")  # зламана контрольна сума
    key_lines = [_rand(string.ascii_letters + string.digits + "+/", 64) for _ in range(12)]
    return Synthetic(
        github_ok=good,
        github_bad=bad,
        aws_id="AK" + "IA" + _rand("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
        aws_secret=_rand(_ALNUM + "+/", 40),
        aws_doc_example="AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
        stripe_test="sk" + "_test_" + _rand(_ALNUM, 32),
        slack_webhook="https://hooks."
        + "slack.com/services/T"
        + _rand(string.ascii_uppercase + string.digits, 9)
        + "/B"
        + _rand(string.ascii_uppercase + string.digits, 9)
        + "/"
        + _rand(_ALNUM, 24),
        db_password=_rand(_ALNUM, 18),
        generic_secret=_rand(_ALNUM, 40),
        history_token=github_token(),
        env_secret=_rand(_ALNUM, 32),
        test_aws_id="AK" + "IA" + _rand("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
        private_key_body="\n".join(key_lines),
    )


# --- залежності -------------------------------------------------------------------------------

REQUIREMENTS = """\
# Навмисно старі версії (лабораторний проєкт sec-auditor)
--extra-index-url http://pypi.lab.invalid/simple
Django==3.2.0
requests==2.19.0
PyYAML==5.3
urllib3==1.24.1
jinja2>=2.10
mylib @ git+https://github.com/example-lab/mylib.git@main
"""

PACKAGE_JSON = {
    "name": "lab-shop-frontend",
    "version": "1.0.0",
    "private": True,
    "scripts": {"postinstall": "node scripts/setup.js", "start": "node server.js"},
    "dependencies": {
        "lodash": "^4.17.4",
        "minimist": "1.2.0",
        "request": "2.88.2",
        "node-sass": "4.14.1",
    },
}


def _npm_entry(version: str, *, integrity: bool = True, **extra: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "version": version,
        "resolved": f"https://registry.npmjs.org/x/-/x-{version}.tgz",
    }
    if integrity:
        # Синтетичний «хеш» — формат sha512-base64, значення випадкове (лише для розбору).
        entry["integrity"] = "sha512-" + _rand(_ALNUM + "+/", 86) + "=="
    entry.update(extra)
    return entry


def package_lock() -> dict[str, object]:
    return {
        "name": "lab-shop-frontend",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "lab-shop-frontend",
                "version": "1.0.0",
                "dependencies": PACKAGE_JSON["dependencies"],
            },
            "node_modules/lodash": _npm_entry("4.17.4"),
            "node_modules/minimist": _npm_entry("1.2.0", integrity=False),
            "node_modules/request": _npm_entry(
                "2.88.2",
                deprecated="request has been deprecated, see https://github.com/request/request/issues/3142",
            ),
            "node_modules/node-sass": _npm_entry("4.14.1", hasInstallScript=True),
        },
    }


GO_MOD = """\
module example.invalid/lab-shop

go 1.21

require (
\tgolang.org/x/text v0.3.0
\tgithub.com/gin-gonic/gin v1.6.0
)
"""

POM_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>invalid.example</groupId>
  <artifactId>lab-shop-backend</artifactId>
  <version>1.0.0</version>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <repositories>
    <repository><id>old-mirror</id><url>http://maven.lab.invalid/repo</url></repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>[2.9,)</version>
    </dependency>
  </dependencies>
</project>
"""


# --- файли з секретами й пастками ---------------------------------------------------------------


def settings_py(s: Synthetic) -> str:
    return f'''"""Налаштування лабораторного магазину. УСІ «ключі» тут синтетичні, згенеровані щойно."""
import os

DEBUG = True
# Знахідка: токен формату GitHub з правильною контрольною сумою → «Підтверджено»
GITHUB_TOKEN = "{s.github_ok}"
# Знахідка Low: формат GitHub, але контрольна сума неправильна → «Виявлено», низька впевненість
OLD_TOKEN = "{s.github_bad}"
# Знахідки: ключі формату AWS
AWS_ACCESS_KEY_ID = "{s.aws_id}"
aws_secret_access_key = "{s.aws_secret}"
# Пастка: приклад із документації AWS
DOCS_KEY = "{s.aws_doc_example}"
# Знахідка: тестовий ключ Stripe (рівень Low)
STRIPE_KEY = "{s.stripe_test}"
SLACK_WEBHOOK = "{s.slack_webhook}"
# Знахідка: пароль в адресі бази даних
DATABASE_URL = "postgres://shop:{s.db_password}@db.lab.invalid:5432/shop"
# Знахідка: «ентропійний» секрет без відомого формату
API_SECRET = "{s.generic_secret}"

# Пастки — це НЕ секрети, інструмент не має їх показувати:
DB_PASSWORD = os.environ["DB_PASSWORD"]
TOKEN_TEMPLATE = "${{SERVICE_TOKEN}}"
EXAMPLE_URL = "postgres://user:password@localhost/db"
REQUEST_ID = "3f2b8c1e-9a4d-4e7b-8c2a-1d5e6f7a8b9c"
SECRET_KEY = "changeme"
LEGACY_KEY = "{_rand(_ALNUM, 40)}"  # sec-auditor: ignore
'''


def private_key(s: Synthetic) -> str:
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end = "-----END " + "RSA PRIVATE KEY-----"
    return f"{begin}\n{s.private_key_body}\n{end}\n"


def test_fixture(s: Synthetic) -> str:
    return f'''"""Фікстура тесту: «ключ» лише в tests/ → знахідка з рівнем Low."""
FAKE_AWS_KEY = "{s.test_aws_id}"
'''


GITIGNORE = """\
node_modules/
__pycache__/
*.pyc
"""


# --- git ------------------------------------------------------------------------------------------


def _git(root: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Окремий «чистий» git для навчального репозиторію: без глобальних налаштувань людини
    # (підпис комітів, хуки, шаблони) — це одноразовий синтетичний репозиторій у lab/.
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    binary = shutil.which("git")
    if binary is None:
        raise SystemExit("git не знайдено — запустіть з --no-git")
    subprocess.run(  # noqa: S603 — git із фіксованими аргументами
        [binary, "-C", str(root), "-c", "user.name=lab", "-c", "user.email=lab@lab.invalid", *args],
        check=True,
        capture_output=True,
        env=env,
    )


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def generate(root: Path = DEFAULT_DIR, *, with_git: bool = True, force: bool = True) -> Synthetic:
    """Створює навчальний проєкт. Повертає синтетичні значення (для тестів: перевірити, що
    жодне з них не потрапило у звіт)."""
    if root.exists():
        if not force:
            raise FileExistsError(root)
        if not (root / ".lab-code-project").is_file():
            raise SystemExit(f"{root} існує і не схожа на навчальний проєкт — не видаляю")
        shutil.rmtree(root, onerror=_force_remove)
    root.mkdir(parents=True)
    s = make_synthetic()
    _write(root, ".lab-code-project", "Згенеровано lab/code_project.py. Можна видалити.\n")
    _write(
        root,
        "README.md",
        "# Лабораторний проєкт sec-auditor\n\nНавмисно вразливий. Не використовуйте як шаблон.\n",
    )
    _write(root, ".gitignore", GITIGNORE)
    use_git = with_git and shutil.which("git") is not None
    if use_git:
        _git(root, "init", "-q", "-b", "main")
        # Коміт 1: «випадково» закомічені .env.production і токен у конфігурації.
        _write(root, "deploy/.env.production", f"DEPLOY_TOKEN={s.history_token}\n")
        _write(root, "deploy/config.py", f'TOKEN = "{s.history_token}"\n')
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", "Початкова версія")
        # Коміт 2: «прибрали» секрет — але в історії він лишився.
        (root / "deploy/.env.production").unlink()
        _write(root, "deploy/config.py", 'import os\n\nTOKEN = os.environ["DEPLOY_TOKEN"]\n')
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", "Прибрати токен з коду")
    _write(root, "requirements.txt", REQUIREMENTS)
    _write(root, "frontend/package.json", json.dumps(PACKAGE_JSON, indent=2) + "\n")
    _write(root, "frontend/package-lock.json", json.dumps(package_lock(), indent=2) + "\n")
    _write(root, "frontend/.npmrc", "registry=http://npm.lab.invalid/\nstrict-ssl=false\n")
    _write(root, "services/api/go.mod", GO_MOD)
    _write(root, "backend/pom.xml", POM_XML)
    _write(root, "shop/settings.py", settings_py(s))
    _write(root, "keys/server.key", private_key(s))
    _write(root, ".env", f"SECRET_KEY={s.env_secret}\n")  # не в .gitignore
    _write(root, ".env.example", "SECRET_KEY=\n")  # шаблон — це нормально
    _write(root, "tests/fixtures/keys.py", test_fixture(s))
    if use_git:
        _git(
            root,
            "add",
            "requirements.txt",
            "frontend",
            "services",
            "backend",
            "shop",
            "tests",
            "README.md",
        )
        _git(root, "add", "-f", "keys/server.key")  # ключ відстежується git — знахідка
        _git(root, "commit", "-q", "-m", "Магазин: залежності й налаштування")
    return s


def _force_remove(func, path, _exc):  # type: ignore[no-untyped-def]
    # На Windows файли в .git бувають «лише для читання» — знімаємо прапорець і пробуємо ще раз.
    os.chmod(path, 0o700)
    func(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Створити навчальний проєкт для перевірки коду")
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_DIR, help="куди (типово lab/code-project)"
    )
    parser.add_argument("--no-git", action="store_true", help="без репозиторію git та історії")
    args = parser.parse_args(argv)
    generate(args.out, with_git=not args.no_git)
    print(f"Готово: {args.out}")
    print(
        f"Перевірити: uv run audit code {args.out} --offline   (або --online — спитає згоду на OSV.dev)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
