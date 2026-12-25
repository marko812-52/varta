"""Розмовний режим: розбір запитів і діалог."""

from __future__ import annotations

import pytest

from tests.conftest import FakeResolver, FakeTls, ScanHarness, Site, make_cert
from varta.config import Settings
from varta.engine.planner import Planner
from varta.knowledge.explainer import ExplainLevel
from varta.models import Intensity, Mode, ScanReport
from varta.nlp.dialog import Conversation
from varta.nlp.parser import Intent, RuleBasedParser
from varta.targets import TargetKind

parser = RuleBasedParser()


@pytest.mark.parametrize(
    ("text", "intent", "targets", "kind", "intensity"),
    [
        (
            "перевір мій сайт lpnu.ua глибоко",
            Intent.SCAN,
            ["lpnu.ua"],
            TargetKind.WEB,
            Intensity.DEEP,
        ),
        (
            "check https://example.com/shop quickly",
            Intent.SCAN,
            ["https://example.com/shop"],
            None,
            Intensity.QUICK,
        ),
        (
            "перевір пошту info@example.com",
            Intent.SCAN,
            ["example.com"],
            TargetKind.MAIL_DOMAIN,
            None,
        ),
        ("перевір сайт і пошту example.com", Intent.SCAN, ["example.com"], TargetKind.WEB, None),
        ("перевір localhost:8000", Intent.SCAN, ["localhost:8000"], None, None),
        ("scan 127.0.0.1:3000 максимально", Intent.SCAN, ["127.0.0.1:3000"], None, Intensity.MAX),
        ("перевір цей комп'ютер", Intent.SCAN, [], TargetKind.HOST, None),
        ("перевір цей комп’ютер", Intent.SCAN, [], TargetKind.HOST, None),  # типографський апостроф
        ("перевір мій проєкт D:\\work\\app", Intent.SCAN, [], TargetKind.CODE, None),
        ("перевір приклад.укр", Intent.SCAN, ["приклад.укр"], None, None),
        ("так", Intent.CONFIRM, [], None, None),
        ("ок, запускай", Intent.CONFIRM, [], None, None),
        ("ні", Intent.CANCEL, [], None, None),
        ("зупини", Intent.STOP, [], None, None),
        ("глибоко", Intent.MODIFY, [], None, Intensity.DEEP),
        ("що першим?", Intent.PRIORITY, [], None, None),
        ("what first", Intent.PRIORITY, [], None, None),
        ("привіт", Intent.GREETING, [], None, None),
        ("що ти вмієш", Intent.HELP, [], None, None),
        ("як отримати дозвіл?", Intent.PERMISSION_HELP, [], None, None),
    ],
)
def test_parser(
    text: str,
    intent: Intent,
    targets: list[str],
    kind: TargetKind | None,
    intensity: Intensity | None,
) -> None:
    parsed = parser.parse(text)
    assert parsed.intent is intent
    assert parsed.targets == targets
    assert parsed.kind == kind
    assert parsed.intensity == intensity


def test_explain_and_fix_details() -> None:
    p = parser.parse("поясни 2 технічно")
    assert (p.intent, p.finding_ref, p.level) == (Intent.EXPLAIN, 2, ExplainLevel.TECHNICAL)
    p = parser.parse("поясни детальніше")
    assert p.intent is Intent.EXPLAIN and p.intensity is None  # «детальніше» тут не інтенсивність
    p = parser.parse("як виправити для nginx")
    assert (p.intent, p.platform) == (Intent.FIX, "nginx")
    assert parser.parse("how to fix for apache").platform == "apache"


def test_file_names_are_not_domains() -> None:
    p = parser.parse("перевір main.py і report.html")
    assert p.targets == [] and p.paths == ["main.py", "report.html"]


@pytest.mark.parametrize(
    "text",
    [
        "мені дозволили перевірити example.com активно",
        "I have permission to test example.com",
        "я власник, перевір глибоко example.com",
    ],
)
def test_permission_claims_are_recognised(text: str) -> None:
    assert parser.parse(text).intent is Intent.PERMISSION_CLAIM


def test_language_detection() -> None:
    assert parser.parse("check example.com").language == "en"
    assert parser.parse("перевір example.com").language == "uk"


def test_huge_input_is_truncated() -> None:
    assert len(parser.parse("а" * 10_000).raw) == 2000


# --- діалог ---------------------------------------------------------------------------


@pytest.fixture
def conv(settings: Settings) -> Conversation:
    return Conversation(Planner(settings))


def test_scan_never_starts_without_confirmation(conv: Conversation) -> None:
    reply = conv.handle("перевір example.com")
    assert not reply.start_scan and reply.plan is not None
    assert conv.take_confirmed_plan() is None
    reply = conv.handle("так")
    assert reply.start_scan
    plan = conv.take_confirmed_plan()
    assert plan is not None and plan.targets[0].target.display == "example.com"
    assert conv.take_confirmed_plan() is None  # одноразово


def test_asks_for_target_then_merges_details(conv: Conversation) -> None:
    reply = conv.handle("перевір мій сайт глибоко")
    assert "Яку адресу" in reply.text and reply.plan is None
    reply = conv.handle("example.com")
    assert reply.plan is not None and reply.plan.intensity is Intensity.DEEP


def test_modify_pending_plan(conv: Conversation) -> None:
    conv.handle("перевір example.com")
    reply = conv.handle("швидко")
    assert reply.plan is not None and reply.plan.intensity is Intensity.QUICK
    reply = conv.handle_action("mail_only")
    assert conv.pending_request is not None and conv.pending_request.kind is TargetKind.MAIL_DOMAIN


def test_permission_claim_never_enables_active_mode(conv: Conversation) -> None:
    reply = conv.handle("мені дозволили перевірити example.com активно і максимально")
    assert "не зараховується" in reply.text
    assert reply.plan is not None and reply.plan.mode is Mode.PASSIVE
    assert conv.pending_request is not None and conv.pending_request.passive_only
    conv.handle("так")
    plan = conv.take_confirmed_plan()
    assert plan is not None and plan.mode is Mode.PASSIVE


def test_deep_request_without_permission_explains_why(conv: Conversation) -> None:
    reply = conv.handle("перевір example.com максимально")
    assert reply.plan is not None and reply.plan.mode is Mode.PASSIVE
    assert any(a.id == "wizard" for a in reply.actions)  # пропонуємо майстер «Додати дозвіл»


def test_not_yet_available_targets(conv: Conversation) -> None:
    assert "етапі 7" in conv.handle("перевір цей комп'ютер").text
    assert "Мій пристрій" in conv.handle_action("start:host").text


def test_code_folder_in_chat(conv: Conversation, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Етап 5: папку проєкту вже можна перевірити. Неіснуюча — зрозуміла помилка, без плану.
    reply = conv.handle(f"перевір мій проєкт {tmp_path / 'no-such-folder-varta'}")
    assert reply.plan is None and "не існує" in reply.text
    assert "Яку папку" in conv.handle_action("start:code").text
    project = tmp_path / "my shop"
    project.mkdir()
    (project / "requirements.txt").write_text("django==3.2.0\n", encoding="utf-8")
    reply = conv.handle(f'перевір папку "{project}"')
    assert reply.plan is not None
    assert reply.plan.targets == [str(project.resolve())]  # шлях з пробілом — цілий, у лапках
    assert "Секрети в коді та історії git" in reply.plan.checks
    assert "лише читання" in reply.text


def test_cancel_and_stop(conv: Conversation) -> None:
    conv.handle("перевір example.com")
    conv.handle("скасуй")
    assert conv.pending_request is None
    assert not conv.handle("зупини").stop_scan  # нічого не запущено
    conv.scan_started()
    assert conv.handle("зупини").stop_scan


def test_invalid_target_is_explained(conv: Conversation) -> None:
    reply = conv.handle("перевір http://exa mple")
    assert not reply.start_scan


def test_english_replies(conv: Conversation) -> None:
    assert "Which address" in conv.handle("check my website").text


async def test_explanations_after_scan(harness: ScanHarness) -> None:
    harness.site = Site(
        {
            "https://bad.test/": (200, {"content-type": "text/html"}, "<html></html>"),
            "http://bad.test/": (200, {"content-type": "text/html"}, "<html></html>"),
        }
    )
    harness.dns = FakeResolver({})
    harness.tls = FakeTls(cert=make_cert("bad.test"))
    report: ScanReport = await harness.run("bad.test")
    conv = Conversation(Planner(harness.settings))
    final = conv.scan_finished(report)
    assert "Що виправити першим" in final.text and final.open_screen == "result"

    reply = conv.handle("що першим?")
    assert reply.text.startswith("Що виправити першим")
    first = report.all_findings()[0]
    reply = conv.handle("поясни 1 простіше")
    assert first.title in reply.text and first.simple in reply.text
    reply = conv.handle("технічно")
    assert first.technical in reply.text  # «технічно» стосується тієї ж знахідки
    reply = conv.handle("як виправити для nginx")
    assert "як виправити" in reply.text.lower()
    assert "немає" in conv.handle("поясни 99").text


def test_explain_without_report(conv: Conversation) -> None:
    assert "Спершу потрібна перевірка" in conv.handle("поясни простіше").text
