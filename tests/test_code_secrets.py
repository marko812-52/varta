"""Етап 5: пошук секретів у файлах та історії git.

У репозиторії немає жодного рядка, схожого на справжній ключ: усі «секрети» нижче
складаються з частин і випадкових символів ПІД ЧАС тесту (`fake_*`, `lab.code_project`).
Так GitHub push protection і сканери секретів не плутають тести зі справжнім витоком.
"""

from __future__ import annotations

import base64
import json
import secrets as random
import shutil
import string
import zlib
from pathlib import Path

import pytest

from lab.code_project import generate, github_token
from sec_auditor.code import git
from sec_auditor.code.files import ProjectTree
from sec_auditor.code.secret_scan import group_hits, scan_files, scan_history, sensitive_label
from sec_auditor.code.secrets import (
    Fingerprinter,
    Hit,
    ScanStats,
    base62,
    github_checksum_ok,
    scan_text,
    shannon_entropy,
)

ALNUM = string.ascii_letters + string.digits


def rnd(n: int, alphabet: str = ALNUM) -> str:
    return "".join(random.choice(alphabet) for _ in range(n))


def fp() -> Fingerprinter:
    return Fingerprinter(b"test-salt-0123456789abcdef")


def scan(text: str, rel: str = "config.txt", stats: ScanStats | None = None) -> list[Hit]:
    return scan_text(text, rel, fp(), stats=stats)


def codes(hits: list[Hit]) -> set[str]:
    return {h.detector.code for h in hits}


# --- синтетичні значення відомих форматів (лише під час тесту) ------------------------------------


def fake_jwt() -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return (
        f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'sub': rnd(12)})}.{rnd(43, ALNUM + '-_')}"
    )


FORMATS: list[tuple[str, str]] = [
    # (код знахідки, рядок у файлі)
    ("SEC-AWS-KEY", "aws_id = AK" + "IA" + rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
    ("SEC-AWS-KEY", "aws_secret_access_key = " + rnd(40, ALNUM + "+/")),
    ("SEC-GITLAB-TOKEN", "token: glp" + "at-" + rnd(20)),
    ("SEC-GOOGLE-API-KEY", "key=AI" + "za" + rnd(35)),
    ("SEC-GOOGLE-OAUTH", "client_secret=GOC" + "SPX-" + rnd(28)),
    ("SEC-SLACK-TOKEN", "slack = xo" + "xb-" + rnd(11, string.digits) + "-" + rnd(24)),
    (
        "SEC-SLACK-WEBHOOK",
        "hook = https://hooks.sl"
        + "ack.com/services/T"
        + rnd(9, "ABCDEFGHJK0123")
        + "/B"
        + rnd(9, "ABCDEFGHJK0123")
        + "/"
        + rnd(24),
    ),
    ("SEC-STRIPE-LIVE", "stripe = sk" + "_live_" + rnd(30)),
    ("SEC-STRIPE-TEST", "stripe = sk" + "_test_" + rnd(30)),
    ("SEC-NPM-TOKEN", "//registry.npmjs.org/:_authToken=np" + "m_" + rnd(36)),
    ("SEC-PYPI-TOKEN", "password = py" + "pi-AgEIcHlwaS5vcmc" + rnd(60, ALNUM + "-_")),
    ("SEC-TELEGRAM-BOT", "bot = " + rnd(9, string.digits) + ":A" + "A" + rnd(33)),
    ("SEC-JWT", "auth = " + fake_jwt()),
    (
        "SEC-URL-PASSWORD",
        "DATABASE_URL=postgres://shop:" + rnd(16) + "@db.internal.invalid:5432/shop",
    ),
]


@pytest.mark.parametrize(("code", "line"), FORMATS, ids=[c for c, _ in FORMATS])
def test_known_formats(code: str, line: str) -> None:
    hits = scan(line + "\n")
    assert code in codes(hits), line[:20]


def test_private_key_block() -> None:
    begin, end = (
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "-----END " + "OPENSSH PRIVATE KEY-----",
    )
    body = "\n".join(rnd(70, ALNUM + "+/") for _ in range(6))
    hits = scan(f"{begin}\n{body}\n{end}\n", "deploy/id_ed25519")
    assert codes(hits) == {"SEC-PRIVATE-KEY"}
    # У рядку коду з \n всередині лапок — теж знаходимо.
    inline = f'KEY = "{begin}\\n{body.replace(chr(10), "")}\\n{end}"'
    assert "SEC-PRIVATE-KEY" in codes(scan(inline, "app.py"))
    # Скорочений приклад з документації — ні.
    assert not scan(f"{begin}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC...\n{end}\n", "README.md")


# --- офлайн-перевірка контрольної суми GitHub ----------------------------------------------------------


def test_github_checksum() -> None:
    token = github_token()
    assert github_checksum_ok(token)
    broken = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert not github_checksum_ok(broken)
    body = rnd(30)
    assert len(base62(zlib.crc32(body.encode()))) == 6
    assert base62(0) == "000000" and base62(61, 1) == "z"


HEX = "0123456789abcdef"
# Префікси складаємо з частин, щоб у вихідному коді тестів не було рядка, схожого на токен.
GITHUB_PREFIXES = tuple("gh" + c for c in "pousr")


def gh_token(prefix: str, *, valid: bool = True) -> str:
    """Синтетичний токен формату GitHub: prefix_ + 30 символів + CRC32 у base62 (або зламана сума)."""
    body = rnd(30)
    tail = base62(zlib.crc32(body.encode("ascii")))
    if not valid:
        tail = tail[:-1] + ("A" if tail[-1] != "A" else "B")
    return f"{prefix}_{body}{tail}"


def test_github_token_confirmed_only_with_valid_checksum() -> None:
    stats = ScanStats()
    token = github_token()
    broken = token[:-1] + ("A" if token[-1] != "A" else "B")
    hits = scan(f'GITHUB_TOKEN = "{token}"\nOLD_TOKEN = "{broken}"\n', "settings.py", stats)
    # Зламана сума НЕ зникає: це знахідка «Виявлено» з позначкою, а не «схожий на секрет рядок».
    assert [(h.detector.code, h.line, h.validated, h.checksum_failed) for h in hits] == [
        ("SEC-GITHUB-TOKEN", 1, True, False),
        ("SEC-GITHUB-TOKEN", 2, False, True),
    ]
    assert stats.bad_checksum == 1


@pytest.mark.parametrize("prefix", GITHUB_PREFIXES)
def test_github_all_prefixes_good_and_broken_checksum(prefix: str) -> None:
    stats = ScanStats()
    good, bad = gh_token(prefix), gh_token(prefix, valid=False)
    hits = scan(f"TOKEN={good}\nOLD={bad}\n", "deploy.env", stats)
    assert [(h.detector.id, h.line, h.validated, h.checksum_failed) for h in hits] == [
        ("github_token", 1, True, False),
        ("github_token", 2, False, True),
    ]
    assert stats.bad_checksum == 1 and not stats.skipped
    assert all(good not in repr(h) and bad not in repr(h) for h in hits)


def test_github_fine_grained_is_detected_without_checksum() -> None:
    token = "github" + "_pat_" + rnd(22) + "_" + rnd(59)
    hits = scan(f"token: {token}\n", "ci.yml")
    assert [(h.detector.id, h.validated, h.checksum_failed) for h in hits] == [
        ("github_fine_grained", False, False)
    ]


@pytest.mark.parametrize(
    "template",
    [
        'GITHUB_TOKEN = "{v}"',
        "gh_pat: {v}",
        "export GH_TOKEN={v}",
        "github.oauth-token = {v}",
        "git clone https://{v}@github.com/org/repo.git",
        "remote = https://x-access-token:{v}@github.com/org/repo",
    ],
)
def test_github_legacy_40_hex_tokens_are_not_lost(template: str) -> None:
    value = rnd(40, HEX)
    hits = scan(template.format(v=value) + "\n", "config.txt")
    assert len(hits) == 1, hits
    assert hits[0].detector.code == "SEC-GITHUB-TOKEN" and hits[0].detector.id.startswith(
        "github_legacy"
    )
    assert not hits[0].validated and hits[0].length == 40


@pytest.mark.parametrize(
    "template",
    [
        'commit = "{v}"',  # SHA-1 коміту без контексту GitHub — не токен
        "GITHUB_SHA={v}",  # змінна GitHub Actions із SHA коміту
        "github_path = {v}",  # «pat» тут — частина слова «path»
        "see https://github.com/org/repo/commit/{v}",
        "uses: actions/checkout@{v}",
    ],
)
def test_github_legacy_traps(template: str) -> None:
    assert scan(template.format(v=rnd(40, HEX)) + "\n", "config.txt") == []


def test_github_legacy_hash_name_leaves_trace() -> None:
    stats = ScanStats()
    assert scan(f'github_token_sha = "{rnd(40, HEX)}"\n', "config.txt", stats) == []
    # Не секрет (назва каже «хеш»), але й не мовчимо: причина й місце — у статистиці для звіту.
    assert stats.skipped == {"not_secret_name": 1}
    assert stats.skipped_places == {"not_secret_name": ["config.txt:1"]}


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("aws = AK" + "IA" + "IOSFODNN7" + "EXAMPLE", "doc_example"),
        ("url = postgres://user:password@localhost/db", "placeholder"),
        ('api_key = "your_api_key_here"', "placeholder"),
        ('token = "${SERVICE_TOKEN}"', "placeholder"),
        ('API_KEY = "' + rnd(40) + '"  # sec-auditor: ignore', "suppressed"),
        ('password_hash = "' + rnd(40) + '"', "not_secret_name"),
        # Приклади коду в YAML/Markdown (власні правила SAST): вираз чи «…», а не значення.
        ("const token = Math.random().toString(36).slice(2);", "placeholder"),
        ("token := fmt.Sprint(rand.Int63())", "placeholder"),
        ("POSTGRES_PASSWORD: …значення…", "placeholder"),
    ],
)
def test_filtered_matches_always_leave_a_trace(line: str, reason: str) -> None:
    stats = ScanStats()
    assert scan(line + "\n", "settings.cfg", stats) == []
    assert stats.skipped.get(reason) == 1, stats.skipped
    assert stats.skipped_places[reason] == ["settings.cfg:1"]


def test_skip_trace_keeps_only_a_few_places_and_never_values() -> None:
    stats = ScanStats()
    value = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
    scan("".join(f"k{i} = {value}\n" for i in range(12)), "many.cfg", stats)
    assert stats.skipped["doc_example"] == 12
    assert len(stats.skipped_places["doc_example"]) == 5
    assert value not in repr(stats)


# --- пастки: те, що НЕ є секретом ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'password = os.environ["DB_PASSWORD"]',
        'token = "${SERVICE_TOKEN}"',
        "api_key: {{ vault_api_key }}",
        'SECRET_KEY = "changeme"',
        'api_key = "your_api_key_here"',
        "url = postgres://user:password@localhost/db",
        "aws = AK" + "IA" + "IOSFODNN7" + "EXAMPLE",  # приклад з документації AWS
        'request_id = "3f2b8c1e-9a4d-4e7b-8c2a-1d5e6f7a8b9c"',
        'password = "aaaaaaaaaaaaaaaaaaaa"',
        "secret = self.settings.secret_value",
        'LEGACY = "' + rnd(40) + '"  # sec-auditor: ignore',
        'token = "' + rnd(40) + '"  # pragma: allowlist secret',
    ],
)
def test_traps_are_not_reported(line: str) -> None:
    assert scan(line + "\n", "app.py") == []


def test_suppressed_lines_are_counted() -> None:
    stats = ScanStats()
    scan('API_KEY = "' + rnd(40) + '"  # sec-auditor: ignore\n', "app.py", stats)
    assert stats.suppressed == 1


def test_generic_entropy() -> None:
    value = rnd(40)
    # Пароль із дужками — не «виклик методу»: фільтр виразів не має його ховати.
    assert codes(scan('db_password: "Qx7(pL2)vR9!mZ"\n', "config.yml")) == {"SEC-GENERIC"}
    hits = scan(f'API_SECRET = "{value}"\n', "settings.py")
    assert codes(hits) == {"SEC-GENERIC"} and hits[0].generic and hits[0].entropy > 4
    assert scan("API_SECRET = some_function(arg)\n", "settings.py") == []  # код без лапок
    assert scan(f"API_SECRET={value}\n", "package-lock.json") == []  # lock-файли — лише формати
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy(rnd(64)) > 4.5


def test_test_dirs_are_marked() -> None:
    line = "key = AK" + "IA" + rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") + "\n"
    assert scan(line, "tests/fixtures/keys.py")[0].in_test_dir
    assert not scan(line, "src/keys.py")[0].in_test_dir


# --- відбиток замість значення ---------------------------------------------------------------------------


def test_fingerprint_never_contains_value(tmp_path: Path) -> None:
    value = rnd(40)
    hits = scan(f'API_SECRET = "{value}"\n', "settings.py")
    hit = hits[0]
    assert value not in repr(hit) and value[:12] not in repr(hit)
    assert hit.fingerprint == fp()(value) and len(hit.fingerprint) == 16
    # Сіль своя для кожного комп'ютера: той самий секрет — інший відбиток.
    other = Fingerprinter.for_dir(tmp_path)
    assert other(value) != hit.fingerprint
    salt = (tmp_path / "secret-salt").read_text(encoding="ascii")
    assert len(bytes.fromhex(salt)) >= 16
    assert Fingerprinter.for_dir(tmp_path)(value) == other(value)  # сіль стабільна


# --- чутливі файли ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "sensitive"),
    [
        (".env", True),
        (".env.production", True),
        (".env.example", False),
        ("id_rsa", True),
        ("server.key", True),
        ("credentials.json", True),
        ("settings.py", False),
    ],
)
def test_sensitive_label(name: str, sensitive: bool) -> None:
    assert (sensitive_label(name) is not None) is sensitive


# --- історія git (на згенерованому навчальному проєкті) ----------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git не встановлено")


@pytest.fixture
def lab_project(tmp_path: Path):  # type: ignore[no-untyped-def]
    root = tmp_path / "code-project"
    values = generate(root)
    return root, values


@needs_git
def test_history_finds_removed_secret(lab_project) -> None:  # type: ignore[no-untyped-def]
    root, values = lab_project
    stats, history = ScanStats(), git.HistoryStats()
    tree = ProjectTree(root)
    file_hits = scan_files(tree, fp(), stats)
    history_hits = scan_history(root, fp(), stats, history, max_commits=100, stop=lambda: None)
    assert history.commits == 3
    token_fp = fp()(values.history_token)
    assert not any(h.fingerprint == token_fp for h in file_hits)  # у файлах його вже немає
    in_history = [h for h in history_hits if h.fingerprint == token_fp]
    assert {h.rel for h in in_history} == {"deploy/.env.production", "deploy/config.py"}
    assert all(h.commit and h.detector.code == "SEC-GITHUB-TOKEN" for h in in_history)
    groups = {g.fingerprint: g for g in group_hits(file_hits, history_hits)}
    assert groups[token_fp].place_count == 2 and not groups[token_fp].hits
    # Ключ, який досі у файлі, теж є в історії — це одне місце, але коміт пам'ятаємо.
    aws = groups[fp()(values.aws_id)]
    assert aws.place_count == 1 and aws.commits
    added = git.added_paths(root, max_commits=100)
    assert "deploy/.env.production" in added
    assert not (root / "deploy/.env.production").exists()


@needs_git
def test_history_respects_stop(lab_project) -> None:  # type: ignore[no-untyped-def]
    from sec_auditor.core.errors import StopRequested

    root, _ = lab_project

    def stop() -> None:
        raise StopRequested("зупинено")

    with pytest.raises(StopRequested):
        scan_history(root, fp(), ScanStats(), git.HistoryStats(), max_commits=100, stop=stop)


@needs_git
def test_git_is_read_only(lab_project) -> None:  # type: ignore[no-untyped-def]
    """Після сканування в репозиторії нічого не змінилося: ні файли, ні індекс, ні refs."""
    root, _ = lab_project

    def snapshot() -> dict[str, bytes]:
        return {
            str(p.relative_to(root)): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file() and "objects" not in p.parts
        }

    before = snapshot()
    scan_history(root, fp(), ScanStats(), git.HistoryStats(), max_commits=100, stop=lambda: None)
    git.added_paths(root, max_commits=100)
    git.tracked_files(root)
    assert snapshot() == before


def test_our_own_mask_marker_is_a_placeholder() -> None:
    # Регресія з реального прогону: папка зі звітами sec-auditor містить рядки на кшталт
    # «POSTGRES_PASSWORD: ‹приховано›» — це наш маркер маскування, а не пароль.
    from sec_auditor.code.redact import MASK

    stats = ScanStats()
    hits = scan(f"POSTGRES_PASSWORD: {MASK}\nDB_PASSWORD = '{MASK}'\n", "report.html", stats)
    assert hits == []
    assert stats.skipped.get("placeholder") == 2, stats.skipped
