"""Письмові дозволи (розділ 2 ТЗ): модель, лист-запит, аналіз доказу, сховище, політика."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from sec_auditor.core.permissions import PermissionBasis
from sec_auditor.models import Intensity
from sec_auditor.permits.evidence import EvidenceRejected, assess, own_words, parse_evidence
from sec_auditor.permits.letter import (
    CONSENT_PHRASE_EN,
    CONSENT_PHRASE_UK,
    LetterRequest,
    render_letter,
)
from sec_auditor.permits.model import (
    Grantor,
    PermitDraft,
    PermitStatus,
    parse_exclusions,
    parse_targets,
)
from sec_auditor.permits.policy import StandardPolicy
from sec_auditor.permits.store import PermitNotFound, PermitStore

TODAY = date(2026, 11, 28)
OWNER_REPLY = (
    "From: Олена Директор <director@example.com>\n"
    "Subject: Re: запит\n\n"
    "Дозволяю перевірку example.com.\n\n"
    "> Підтверджую, що маю право дозволити цю перевірку, і дозволяю її.\n"
).encode()


def draft(**overrides: Any) -> PermitDraft:
    data: dict[str, Any] = {
        "requested_by": "Аудитор",
        "grantor": Grantor(name="Олена Директор", role="директор", email="director@example.com"),
        "organization": "ТОВ Приклад",
        "targets": ["example.com"],
        "valid_from": TODAY,
        "emergency_contact": "+380 00 000 00 00",
        "user_attested": True,
    }
    data.update(overrides)
    return PermitDraft(**data)


def add_permit(store: PermitStore, evidence: bytes = OWNER_REPLY, **overrides: Any):  # type: ignore[no-untyped-def]
    return store.add(draft(**overrides), evidence, "reply.txt")


def policy(store: PermitStore, today: date = TODAY, **kwargs: Any) -> StandardPolicy:
    return StandardPolicy(store, today=lambda: today, **kwargs)


# --- лист-запит --------------------------------------------------------------------------


def test_letter_has_everything_the_spec_requires() -> None:
    req = LetterRequest(
        requester_name="Марко",
        requester_contact="marko@example.org",
        organization="ТОВ Приклад",
        targets=["https://Example.com/shop", "www.example.com"],
        valid_from=TODAY,
        emergency_contact="+380 11",
    )
    subject, body = render_letter(req)
    assert req.request_code in subject and req.request_code in body
    assert CONSENT_PHRASE_UK in body and CONSENT_PHRASE_EN in body  # власник може просто погодитись
    assert "«Дозволяю»" in body
    for part in ("Марко", "example.com", "www.example.com", "28.11.2026", "28.12.2026", "+380 11"):
        assert part in body
    # Що буде і чого НЕ буде зроблено — обидві частини, обома мовами.
    for part in (
        "Що буде зроблено",
        "Чого НЕ буде зроблено",
        "What will be done",
        "What will NOT be done",
    ):
        assert part in body
    assert "без читання даних" in body and "ліміт швидкості" in body


def test_letter_rejects_wildcards() -> None:
    with pytest.raises(ValidationError, match="маски"):
        LetterRequest(requester_name="a", requester_contact="b@c.d", targets=["*.example.com"])


# --- модель ------------------------------------------------------------------------------


def test_targets_are_normalized_and_explicit() -> None:
    assert parse_targets(["https://Example.com/x", "example.com:443", "WWW.example.com"]) == [
        "example.com",
        "www.example.com",
    ]
    with pytest.raises(ValueError, match="маски"):
        parse_targets(["*.example.com"])
    with pytest.raises(ValueError, match="жодної"):
        parse_targets(["  "])
    with pytest.raises(ValueError, match="Забагато"):
        parse_targets([f"h{i}.example.com" for i in range(21)])


def test_exclusions_parsing() -> None:
    hosts, paths = parse_exclusions(
        [
            "/admin",
            "shop.example.com",
            "example.com/private/",
            "https://example.com/x?y=1",
            "",
            "/admin",
        ]
    )
    assert hosts == ["shop.example.com"]
    assert paths == ["/admin", "/private/", "/x"]


def test_draft_defaults_and_limits() -> None:
    d = draft()
    assert d.valid_to == TODAY + timedelta(days=30)  # типово — 30 днів
    with pytest.raises(ValidationError, match="раніша"):
        draft(valid_to=TODAY - timedelta(days=1))
    with pytest.raises(ValidationError, match="366"):
        draft(valid_to=TODAY + timedelta(days=400))
    with pytest.raises(ValidationError, match="глибоко"):
        draft(max_intensity=Intensity.STANDARD)
    with pytest.raises(ValidationError, match="підтвердити"):
        draft(user_attested=False)
    with pytest.raises(ValidationError, match="пошти"):
        draft(grantor=Grantor(name="x", email="not-an-email"))


# --- аналіз доказу -------------------------------------------------------------------------


def test_sender_from_target_domain_with_consent_is_strong() -> None:
    a = assess(parse_evidence(OWNER_REPLY, "reply.txt"), ["example.com"])
    assert a.strength == "strong"
    assert a.sender_domain == "example.com"
    assert "дозволяю" in a.consent_words
    assert any("з домену цілі" in h for h in a.hints)


def test_other_domain_is_weak_but_not_blocked() -> None:
    text = "From: boss@gmail.com\n\nДозволяю перевірку example.com".encode()
    a = assess(parse_evidence(text, "reply.txt"), ["example.com"])
    assert a.strength == "weak"
    assert any("не з домену цілі" in w for w in a.warnings)
    assert any("безкоштовному" in w for w in a.warnings)


def test_negation_and_quotes_are_not_consent() -> None:
    no = "From: director@example.com\n\nНі, не дозволяю.\n\n> ...і дозволяю її.".encode()
    a = assess(parse_evidence(no, "r.txt"), ["example.com"])
    assert a.strength == "weak" and not a.consent_words
    assert any("заперечення" in w for w in a.warnings)
    # Лише цитата нашого листа — не згода.
    quoted = "From: director@example.com\n\n> Підтверджую ... і дозволяю її.\n".encode()
    assert assess(parse_evidence(quoted, "r.txt"), ["example.com"]).consent_words == []
    outlook = "OK\n\n-----Original Message-----\nДозволяю".encode()
    assert "Дозволяю" not in own_words(outlook.decode())


def test_pasting_the_request_letter_itself_is_flagged() -> None:
    _, body = render_letter(
        LetterRequest(requester_name="a", requester_contact="a@b.cd", targets=["example.com"])
    )
    a = assess(parse_evidence(body.encode(), "letter.txt"), ["example.com"])
    assert a.strength == "weak"
    assert any("самого листа-запиту" in w for w in a.warnings)


def test_eml_is_parsed_with_auth_results_hint() -> None:
    eml = (
        b"From: =?utf-8?b?0J7Qu9C10L3QsA==?= <director@mail.example.com>\r\n"
        b"To: me@example.org\r\n"
        b"Subject: Re: permission\r\n"
        b"Authentication-Results: mx.example.org; dkim=pass header.d=example.com\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"I authorize the assessment of example.com.\r\n"
    )
    parsed = parse_evidence(eml, "reply.eml")
    assert parsed.kind == "eml" and parsed.sender == "director@mail.example.com"
    a = assess(parsed, ["www.example.com"])
    assert a.strength == "strong"  # піддомен організаційного домену цілі
    assert any("DKIM: pass" in h for h in a.hints)
    assert any("DKIM-підпису буде додано" in w for w in a.warnings)


def test_binary_evidence_is_hashed_but_not_read() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
    parsed = parse_evidence(png, "screenshot.png")
    assert parsed.kind == "image" and parsed.text is None
    a = assess(parsed, ["example.com"])
    assert a.strength == "weak" and any("OCR" in w for w in a.warnings)


@pytest.mark.parametrize(
    ("data", "name", "message"),
    [
        (b"", "a.txt", "порожній"),
        (b"not a pdf", "a.pdf", "не схожий"),
        (b"RIFF0000WAVE", "a.webp", "не схожий"),
        (b"x", "a.exe", "Непідтримуваний"),
        (b"no headers here", "a.eml", "From"),
        (b"a\x00b", "a.txt", "двійкові"),
        (b"x" * (10 * 1024 * 1024 + 1), "a.txt", "завеликий"),
    ],
)
def test_bad_evidence_is_rejected(data: bytes, name: str, message: str) -> None:
    with pytest.raises(EvidenceRejected, match=message):
        parse_evidence(data, name)


# --- сховище -------------------------------------------------------------------------------


def test_add_stores_copy_hash_and_journal(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store, exclusions=["/admin"])
    folder = tmp_path / auth.id
    assert (folder / "evidence.txt").read_bytes() == OWNER_REPLY
    assert auth.evidence.sha256 == __import__("hashlib").sha256(OWNER_REPLY).hexdigest()
    assert auth.intact and auth.excluded_paths == ["/admin"]
    assert store.get(auth.id).record_sha256 == auth.record_sha256
    journal = [
        json.loads(line) for line in (tmp_path / "journal.jsonl").read_text("utf-8").splitlines()
    ]
    assert journal[0]["event"] == "added" and journal[0]["permit"] == auth.id
    assert store.status(auth, TODAY) is PermitStatus.ACTIVE


@pytest.mark.parametrize(
    "reply",
    [
        "ну ок, напевно",  # знайдено ручним проходом майстра: ставало чинним дозволом
        "From: director@example.com\n\nНі, не дозволяю перевірку example.com.",
        "From: director@example.com\n\n> Підтверджую ... і дозволяю її.\n",  # лише цитата
    ],
)
def test_readable_reply_without_consent_is_not_saved(tmp_path: Path, reply: str) -> None:
    store = PermitStore(tmp_path)
    with pytest.raises(EvidenceRejected, match="немає згоди"):
        add_permit(store, reply.encode())
    assert store.list() == []


def test_weak_but_consenting_reply_is_still_saved(tmp_path: Path) -> None:
    # Інший домен / безкоштовна пошта — попередження, але рішення за користувачем (ETHICS.md).
    store = PermitStore(tmp_path)
    auth = add_permit(store, "From: boss@gmail.com\n\nДозволяю перевірку example.com".encode())
    assert auth.evidence.assessment.strength == "weak"


def test_editing_permit_file_by_hand_voids_it(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    path = tmp_path / auth.id / "permit.json"
    data = json.loads(path.read_text("utf-8"))
    data["valid_to"] = "2030-01-01"  # «продовжити дозвіл руками»
    path.write_text(json.dumps(data), encoding="utf-8")
    fresh = PermitStore(tmp_path)
    assert fresh.status(fresh.get(auth.id), TODAY) is PermitStatus.TAMPERED
    decision = policy(fresh).check_active("example.com", intensity=Intensity.DEEP)
    assert not decision.allowed and "змінено" in decision.reason


def test_replacing_evidence_voids_permit(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    (tmp_path / auth.id / "evidence.txt").write_bytes(b"something else")
    assert store.status(store.get(auth.id), TODAY) is PermitStatus.TAMPERED
    assert not policy(store).check_active("example.com", intensity=Intensity.DEEP).allowed


def test_evidence_file_name_cannot_traverse(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    path = tmp_path / auth.id / "permit.json"
    data = json.loads(path.read_text("utf-8"))
    data["evidence"]["file"] = "../../secret.txt"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert PermitStore(tmp_path).list() == []  # такий запис просто не завантажується


def test_revoke_is_recorded_and_permanent(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    revoked = store.revoke(auth.id, "клієнт передумав", now=datetime(2026, 11, 29, tzinfo=UTC))
    assert revoked.revoked_at is not None and revoked.intact  # відкликання не ламає хеш
    assert store.status(revoked, TODAY) is PermitStatus.REVOKED
    store.revoke(auth.id)  # повторне відкликання нічого не змінює
    assert store.get(auth.id).revoke_reason == "клієнт передумав"
    events = [
        json.loads(x)["event"] for x in (tmp_path / "journal.jsonl").read_text("utf-8").splitlines()
    ]
    assert events == ["added", "revoked"]


def test_erasing_revocation_by_hand_does_not_revive_permit(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    store.revoke(auth.id, "стоп")
    path = tmp_path / auth.id / "permit.json"
    data = json.loads(path.read_text("utf-8"))
    data["revoked_at"] = None  # «повернути» дозвіл, стерши відкликання
    data["revoke_reason"] = None
    path.write_text(json.dumps(data), encoding="utf-8")
    fresh = PermitStore(tmp_path)
    assert fresh.status(fresh.get(auth.id), TODAY) is PermitStatus.REVOKED
    assert not policy(fresh).check_active("example.com", intensity=Intensity.DEEP).allowed


@pytest.mark.parametrize("bad", ["../x", "p-1", "p-20261128-zzzzzz", "permit.json"])
def test_get_validates_id(tmp_path: Path, bad: str) -> None:
    with pytest.raises(PermitNotFound):
        PermitStore(tmp_path).get(bad)


# --- політика -------------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", "app.localhost"])
def test_this_computer_needs_no_permit(tmp_path: Path, host: str) -> None:
    decision = policy(PermitStore(tmp_path)).check_active(host, intensity=Intensity.MAX)
    assert decision.allowed and decision.basis is PermissionBasis.LOCAL


def test_private_network_needs_one_confirmation(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    decision = policy(store).check_active("192.168.1.10", intensity=Intensity.DEEP)
    assert not decision.allowed and decision.needs_confirmation
    confirmed = policy(store, confirmed_private=["192.168.1.10"])
    assert confirmed.check_active("192.168.1.10", intensity=Intensity.DEEP).allowed
    # Підтвердження не переноситься на іншу адресу.
    assert not confirmed.check_active("192.168.1.11", intensity=Intensity.DEEP).allowed


def test_public_host_without_permit_is_refused_with_guidance(tmp_path: Path) -> None:
    decision = policy(PermitStore(tmp_path)).check_active("example.com", intensity=Intensity.DEEP)
    assert not decision.allowed
    assert "Додати дозвіл" in decision.reason and "audit permit add" in decision.reason


def test_permit_is_enforced_exactly(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    add_permit(
        store,
        exclusions=["/admin", "shop.example.com"],
        targets=["example.com", "shop.example.com"],
    )
    p = policy(store)
    ok = p.check_active("example.com", intensity=Intensity.DEEP, path="/search")
    assert ok.allowed and ok.basis is PermissionBasis.PERMIT
    assert ok.report_entry["evidence_sha256"] and ok.report_entry["granted_by"].startswith("Олена")
    refusals = {
        "інший хост": p.check_active("www.example.com", intensity=Intensity.DEEP),
        "інтенсивність": p.check_active("example.com", intensity=Intensity.MAX),
        "шлях": p.check_active("example.com", intensity=Intensity.DEEP, path="/admin/users"),
        "хост-виключення": p.check_active("shop.example.com", intensity=Intensity.DEEP),
    }
    for what, decision in refusals.items():
        assert not decision.allowed, what
    assert "«глибоко»" in refusals["інтенсивність"].reason
    assert "/admin" in refusals["шлях"].reason
    assert p.check_active("example.com", intensity=Intensity.DEEP, path="/administrator").allowed
    assert p.exclusions("example.com") == (["shop.example.com"], ["/admin"])


def test_permit_dates_are_enforced(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    add_permit(store, valid_from=TODAY, valid_to=TODAY + timedelta(days=3))
    before = policy(store, today=TODAY - timedelta(days=1)).check_active(
        "example.com", intensity=Intensity.DEEP
    )
    after = policy(store, today=TODAY + timedelta(days=4)).check_active(
        "example.com", intensity=Intensity.DEEP
    )
    last_day = policy(store, today=TODAY + timedelta(days=3)).check_active(
        "example.com", intensity=Intensity.DEEP
    )
    assert not before.allowed and "почне діяти" in before.reason
    assert not after.allowed and "минув" in after.reason
    assert last_day.allowed  # дата закінчення — включно


def test_revocation_takes_effect_on_the_next_check(tmp_path: Path) -> None:
    store = PermitStore(tmp_path)
    auth = add_permit(store)
    p = policy(store)
    assert p.check_active("example.com", intensity=Intensity.DEEP).allowed
    # Відкликаємо через ІНШИЙ екземпляр сховища — як з іншого вікна чи терміналу.
    PermitStore(tmp_path).revoke(auth.id)
    decision = p.check_active("example.com", intensity=Intensity.DEEP)
    assert not decision.allowed and "відкликано" in decision.reason
