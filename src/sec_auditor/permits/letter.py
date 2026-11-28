"""Лист-запит на дозвіл (крок 1 майстра «Додати дозвіл»).

Лист двомовний (українською, потім англійською) і написаний так, щоб власник міг
просто відповісти «Дозволяю». У ньому чесно перелічено, що буде і чого НЕ буде зроблено,
і є контакт для екстреної зупинки.
"""

from __future__ import annotations

import secrets
from datetime import date, timedelta

from pydantic import BaseModel, Field, field_validator

from sec_auditor.models import Intensity
from sec_auditor.permits.model import DEFAULT_DAYS, parse_targets

CONSENT_PHRASE_UK = "Підтверджую, що маю право дозволити цю перевірку, і дозволяю її."
CONSENT_PHRASE_EN = (
    "I confirm that I have the right to authorize this assessment, and I authorize it."
)


class LetterRequest(BaseModel):
    requester_name: str = Field(min_length=1, max_length=200)
    requester_contact: str = Field(min_length=3, max_length=300)  # пошта або телефон
    organization: str = Field(default="", max_length=200)  # чия система
    targets: list[str]
    valid_from: date = Field(default_factory=date.today)
    valid_to: date | None = None
    max_intensity: Intensity = Intensity.DEEP
    emergency_contact: str = Field(default="", max_length=300)  # типово — контакт автора
    request_code: str = Field(default_factory=lambda: f"SA-REQ-{secrets.token_hex(3).upper()}")

    @field_validator("targets")
    @classmethod
    def _targets(cls, value: list[str]) -> list[str]:
        return parse_targets(value)

    @property
    def end(self) -> date:
        return self.valid_to or self.valid_from + timedelta(days=DEFAULT_DAYS)


def render_letter(req: LetterRequest) -> tuple[str, str]:
    """Повертає (тема, текст листа)."""
    targets = "\n".join(f"  • {t}" for t in req.targets)
    period_uk = f"з {req.valid_from:%d.%m.%Y} по {req.end:%d.%m.%Y} включно"
    period_en = f"from {req.valid_from:%Y-%m-%d} to {req.end:%Y-%m-%d} inclusive"
    emergency = req.emergency_contact or req.requester_contact
    owner_uk = f" ({req.organization})" if req.organization else ""
    deep_uk = "глибоко" if req.max_intensity is Intensity.DEEP else "максимально"
    rate = "не більше 5 запитів на секунду, кілька сотень запитів за всю перевірку"
    rate_en = "at most 5 requests per second and a few hundred requests in total"

    subject = f"Запит дозволу на безпечну перевірку безпеки / Security assessment permission request [{req.request_code}]"
    body = f"""Доброго дня!

Мене звати {req.requester_name}. Прошу дозволу провести безпечну перевірку безпеки
вашої системи{owner_uk}. Мета — знайти слабкі місця й пояснити, як їх виправити.

Цілі (лише ці адреси, без піддоменів і сторонніх сервісів):
{targets}

Період: {period_uk}.
Інтенсивність: «{deep_uk}» — {rate}.

Що буде зроблено:
  • звичайні запити GET/HEAD/OPTIONS, як у браузера;
  • аналіз заголовків, cookies, TLS-сертифіката, записів DNS і пошти;
  • безпечні перевірки на кшталт «чи відображається введений текст без екранування»
    з унікальним нешкідливим маркером — без виконання коду й без читання даних;
  • кожен запит записується в журнал, який я можу вам передати.

Чого НЕ буде зроблено:
  • жодних змін чи видалення даних, жодних форм із POST-запитами;
  • жодного підбору паролів, входу чужими обліковими даними, обходу автентифікації;
  • жодного читання чи збереження ваших даних і секретів;
  • жодних DoS чи стрес-тестів: є ліміт швидкості й автоматична зупинка, якщо сайт
    сповільнюється чи видає помилки;
  • жодних дій за межами переліченого вище.

Екстрена зупинка: {emergency} — напишіть або зателефонуйте, і я зупиню перевірку негайно.
Ви можете відкликати дозвіл будь-коли.

Якщо згодні, просто дайте відповідь на цей лист словом «Дозволяю» або фразою:
«{CONSENT_PHRASE_UK}»

Код запиту: {req.request_code}
З повагою, {req.requester_name}, {req.requester_contact}

----------------------------------------------------------------------

Hello,

My name is {req.requester_name}. I am asking for permission to run a safe security
assessment of your system{f" ({req.organization})" if req.organization else ""}. The goal is to find weaknesses
and explain how to fix them.

Targets (only these addresses, no subdomains or third-party services):
{targets}

Period: {period_en}.
Intensity: "{req.max_intensity.value}" — {rate_en}.

What will be done:
  • ordinary GET/HEAD/OPTIONS requests, like a web browser;
  • analysis of headers, cookies, the TLS certificate, DNS and mail records;
  • safe checks such as "is user input reflected without escaping", using a unique
    harmless marker — no code execution and no data access;
  • every request is logged, and I can share the log with you.

What will NOT be done:
  • no changes or deletion of data, no form submissions with POST;
  • no password guessing, no logging in with other people's credentials, no auth bypass;
  • no reading or storing of your data or secrets;
  • no DoS or stress testing: requests are rate-limited and stop automatically if the
    site slows down or returns errors;
  • nothing outside the list above.

Emergency stop: {emergency} — contact me and I will stop immediately.
You can revoke this permission at any time.

If you agree, simply reply "I authorize" or with the sentence:
"{CONSENT_PHRASE_EN}"

Request code: {req.request_code}
Regards, {req.requester_name}, {req.requester_contact}
"""
    return subject, body
