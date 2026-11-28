"""Аналіз доказу дозволу: «наскільки це схоже на справжню згоду власника».

Це ПІДКАЗКИ, а не гарантії (розділ 2 ТЗ):
* відправник з домену цілі → «сильний доказ»;
* інакше — попередження і «слабкий доказ», але НЕ блокування;
* шукаємо слова згоди (дозволяю, погоджуюсь, allow, authorize, approved...) і заперечення;
* цитати (рядки з `>`, «Original Message») не враховуємо — інакше текст нашого ж листа-запиту
  з фразою «...і дозволяю її» виглядав би як згода.

Програма не може перевірити справжність листа: адресу відправника легко підробити.
Перевірка DKIM-підпису для .eml з'явиться пізніше; поки показуємо лише заголовок
`Authentication-Results`, який додав сервер отримувача, — як підказку.
"""

from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr

from sec_auditor.permits.model import EvidenceAssessment
from sec_auditor.targets import is_ip, organizational_domain

MAX_EVIDENCE_BYTES = 10 * 1024 * 1024

# Дозволені формати й «магічні» байти, за якими звіряємо вміст із розширенням.
_MAGIC: dict[str, tuple[bytes, ...]] = {
    "pdf": (b"%PDF-",),
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "webp": (b"RIFF",),
}
TEXT_EXTENSIONS = frozenset({"txt", "eml"})
ALLOWED_EXTENSIONS = TEXT_EXTENSIONS | frozenset(_MAGIC)

# Слова згоди (основи, без урахування регістру).
_CONSENT = [
    ("дозволяю", r"дозволяю"),
    ("дозволено", r"дозволено"),
    ("погоджуюсь", r"погоджуюс[ья]|погоджуюся"),
    ("згоден", r"\bзгод(?:ен|на)\b"),
    ("allow", r"\ballow(?:ed)?\b"),
    ("authorize", r"\bauthori[sz]e[ds]?\b"),
    ("approved", r"\bapprove[ds]?\b"),
    ("consent", r"\bconsent\b"),
    ("agree", r"\bagreed?\b"),
]
# Заперечення перед словом згоди: «не дозволяю», "do not authorize", "can't approve".
_NEGATION = re.compile(
    r"(?:\bне|\bні,?|\bnot|\bdon'?t|\bdo not|\bcannot|\bcan'?t|\bwon'?t|\bnever|\brefuse)\s+"
    r"(?:\w+\s+)?(?:дозвол|погодж|згод|allow|authori|approv|consent|agree)",
    re.IGNORECASE,
)
# Початок процитованого листа: далі текст не від власника.
_QUOTE_START = re.compile(
    r"^\s*(?:-{2,}\s*(?:original message|forwarded message|пересланий лист|вихідне повідомлення)"
    r"|(?:on|у|в)\s.{4,120}\s(?:wrote|пише|написав|написала|написал)\s*:\s*$"
    r"|_{5,})",
    re.IGNORECASE | re.MULTILINE,
)
_SENDER_LINE = re.compile(
    r"^\s*(?:from|від|від кого|відправник|sender)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE
)
_EMAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
# Заголовки нашого листа-запиту: якщо вони не в цитаті — це, найімовірніше, сам запит.
_LETTER_HEADINGS = ("Що буде зроблено", "What will be done", "Чого НЕ буде зроблено")
REQUEST_CODE_RE = re.compile(r"\bSA-REQ-[0-9A-F]{6}\b")

FREE_MAIL = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "ukr.net",
        "i.ua",
        "meta.ua",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "gmx.com",
        "gmx.net",
        "mail.com",
    }
)


class EvidenceRejected(ValueError):
    """Файл не підходить як доказ (розмір, формат, вміст не відповідає розширенню)."""


@dataclass
class ParsedEvidence:
    kind: str  # text | eml | pdf | image
    extension: str
    text: str | None  # текст для аналізу (None для PDF і зображень)
    sender: str | None = None
    subject: str | None = None
    auth_results: str | None = None


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1251"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise EvidenceRejected("Не вдалося прочитати текст (очікується UTF-8 або Windows-1251)")


def _extension(filename: str | None) -> str:
    if not filename or "." not in filename:
        return "txt"
    return filename.rsplit(".", 1)[1].lower()


def parse_evidence(data: bytes, filename: str | None) -> ParsedEvidence:
    """Перевіряє розмір і формат, дістає текст і (для .eml) відправника."""
    if not data:
        raise EvidenceRejected("Доказ порожній")
    if len(data) > MAX_EVIDENCE_BYTES:
        raise EvidenceRejected(
            f"Файл завеликий (максимум {MAX_EVIDENCE_BYTES // (1024 * 1024)} МБ)"
        )
    ext = _extension(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise EvidenceRejected(
            "Непідтримуваний формат. Підходять: вставлений текст, .eml, .txt, .pdf, "
            ".png, .jpg, .webp, .gif"
        )
    if ext in _MAGIC:
        if not any(data.startswith(m) for m in _MAGIC[ext]) or (
            ext == "webp" and data[8:12] != b"WEBP"
        ):
            raise EvidenceRejected(f"Вміст файлу не схожий на .{ext}")
        return ParsedEvidence("pdf" if ext == "pdf" else "image", ext, None)
    if ext == "eml":
        message = email.message_from_bytes(data, policy=email.policy.default)
        if not isinstance(message, EmailMessage) or not message.get("from"):
            raise EvidenceRejected("Файл .eml не схожий на лист (немає заголовка From)")
        return ParsedEvidence(
            "eml",
            ext,
            _email_body(message),
            sender=parseaddr(str(message.get("from", "")))[1] or None,
            subject=str(message.get("subject", "")) or None,
            auth_results=str(message.get("authentication-results", "")) or None,
        )
    text = _decode_text(data)
    if "\x00" in text:
        raise EvidenceRejected("Текстовий файл містить двійкові дані")
    return ParsedEvidence("text", ext, text, sender=_sender_from_text(text))


def _email_body(message: EmailMessage) -> str:
    part = message.get_body(preferencelist=("plain", "html"))
    if part is None:
        return ""
    content = part.get_content()
    if not isinstance(content, str):
        return ""
    if part.get_content_type() == "text/html":
        # Грубо прибираємо теги: нам потрібні лише слова, а не розмітка.
        content = re.sub(r"<(script|style)\b.*?</\1>", " ", content, flags=re.I | re.S)
        content = re.sub(r"<br\s*/?>|</p>|</div>", "\n", content, flags=re.I)
        content = re.sub(r"<[^>]+>", " ", content)
    return content


def _sender_from_text(text: str) -> str | None:
    match = _SENDER_LINE.search(text[:4000])
    if match:
        address = _EMAIL.search(match.group(1))
        if address:
            return address.group(0)
    return None


def own_words(text: str) -> str:
    """Лише текст відповіді власника: без процитованих рядків і пересланого листа."""
    cut = _QUOTE_START.search(text)
    if cut:
        text = text[: cut.start()]
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def assess(parsed: ParsedEvidence, targets: list[str]) -> EvidenceAssessment:
    hints: list[str] = []
    warnings: list[str] = []
    sender = parsed.sender.lower() if parsed.sender else None
    sender_domain = sender.rsplit("@", 1)[1] if sender and "@" in sender else None
    domain_match = False

    if sender_domain:
        org_domains = {organizational_domain(t) for t in targets if not is_ip(t)}
        domain_match = any(
            sender_domain == org or sender_domain.endswith(f".{org}") for org in org_domains
        )
        if domain_match:
            hints.append(f"Відправник ({sender}) з домену цілі.")
        else:
            warnings.append(
                f"Відправник ({sender}) не з домену цілі ({', '.join(sorted(org_domains)) or '—'}). "
                "Переконайтеся іншим способом, що це справді власник."
            )
            if sender_domain in FREE_MAIL:
                warnings.append(
                    "Адреса на безкоштовному поштовому сервісі — її може створити будь-хто."
                )
    else:
        warnings.append("Не вдалося визначити відправника.")

    consent: list[str] = []
    if parsed.text is not None:
        words = own_words(parsed.text)
        consent = [name for name, pattern in _CONSENT if re.search(pattern, words, re.I)]
        if _NEGATION.search(words):
            warnings.append("У тексті є заперечення («не дозволяю», “do not allow”) — перечитайте.")
            consent = []
        elif any(h in words for h in _LETTER_HEADINGS):
            warnings.append("Схоже, це текст самого листа-запиту, а не відповідь власника.")
            consent = []
        elif consent:
            hints.append("Знайдено слова згоди: " + ", ".join(consent) + ".")
        else:
            warnings.append("У тексті відповіді не знайдено слів згоди («дозволяю», «allow»...).")
        full = parsed.text
        if REQUEST_CODE_RE.search(full):
            hints.append("Відповідь посилається на код вашого запиту.")
        mentioned = [t for t in targets if t in full.lower()]
        if mentioned:
            hints.append("Ціль згадується в листі: " + ", ".join(mentioned) + ".")
        else:
            warnings.append("Жодна з цілей не згадується в тексті доказу.")
    else:
        kind = "PDF" if parsed.kind == "pdf" else "Скріншот"
        warnings.append(
            f"{kind}: текст автоматично не аналізується (без OCR і сторонніх бібліотек). "
            "Збережено копію і її SHA-256."
        )

    if parsed.kind == "eml":
        if parsed.auth_results:
            dkim = re.search(r"dkim=(\w+)(?:[^;]*?header\.[di]=@?([\w.-]+))?", parsed.auth_results)
            if dkim:
                hints.append(
                    f"Сервер отримувача записав DKIM: {dkim.group(1)}"
                    + (f" (домен {dkim.group(2)})" if dkim.group(2) else "")
                    + ". Це підказка, а не перевірка."
                )
        warnings.append("Власну перевірку DKIM-підпису буде додано пізніше.")

    strong = domain_match and bool(consent)
    return EvidenceAssessment(
        strength="strong" if strong else "weak",
        sender=sender,
        sender_domain=sender_domain,
        consent_words=consent,
        hints=hints,
        warnings=warnings,
    )
