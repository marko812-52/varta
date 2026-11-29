"""Діалог розмовного режиму (спільний для веб-інтерфейсу і терміналу).

Сценарій: користувач пише запит → програма переказує план → користувач підтверджує →
скан запускається → програма підсумовує результат і відповідає на «поясни простіше»,
«як виправити для nginx», «що першим».

Етичні межі тут теж діють:
* скан НІКОЛИ не стартує без явного підтвердження плану;
* слова «мені дозволили» не вмикають активний режим — лише пояснюють, як оформити
  записаний дозвіл (розділ 2 ТЗ);
* у діалог потрапляє тільки текст користувача, а не вміст перевірених сайтів.
"""

from __future__ import annotations

import time
from typing import Literal

from pydantic import BaseModel, Field

from sec_auditor.engine.planner import PlanError, Planner, ScanPlan, ScanRequest
from sec_auditor.knowledge.explainer import (
    PLATFORM_LABELS,
    Explainer,
    ExplainLevel,
    TemplateExplainer,
)
from sec_auditor.models import Finding, Intensity, Mode, ScanReport, Severity
from sec_auditor.nlp.parser import Intent, ParsedRequest, RequestParser, RuleBasedParser
from sec_auditor.targets import TargetKind, parse_code_target

MAX_TARGETS = 5
Lang = Literal["uk", "en"]


class Action(BaseModel):
    """Кнопка під відповіддю. `id` повертається в `Conversation.handle_action`."""

    id: str
    label: str
    primary: bool = False


class PlanSummary(BaseModel):
    """Стислий план для інтерфейсу (картка «План перевірки»)."""

    id: str
    targets: list[str]
    mode: Mode
    intensity: Intensity
    checks: list[str]
    budget: int
    max_minutes: int
    notes: list[str]

    @classmethod
    def of(cls, plan: ScanPlan) -> PlanSummary:
        return cls(
            id=plan.id,
            targets=[t.target.display for t in plan.targets],
            mode=plan.mode,
            intensity=plan.intensity,
            checks=list(dict.fromkeys(c.name for t in plan.targets for c in t.checks)),
            budget=plan.budget,
            max_minutes=plan.max_duration_s // 60,
            notes=plan.notes,
        )


class Reply(BaseModel):
    text: str  # простий текст; **жирний** і переноси рядків інтерфейс показує без HTML
    actions: list[Action] = Field(default_factory=list)
    plan: PlanSummary | None = None
    start_scan: bool = False  # план підтверджено — запустити (`Conversation.confirmed_plan`)
    stop_scan: bool = False
    open_screen: Literal["progress", "result", "permits", "permit_wizard", "history"] | None = None
    # Для майстра «Додати дозвіл»: цілі, які підставити у форму (користувач може змінити).
    wizard_targets: list[str] = Field(default_factory=list)


class Turn(BaseModel):
    role: Literal["user", "assistant"]
    text: str
    ts: float
    actions: list[Action] = Field(default_factory=list)
    plan: PlanSummary | None = None


# --- тексти (uk / en) -----------------------------------------------------------

_T: dict[str, tuple[str, str]] = {
    "intro": (
        "Я — відкритий аудитор безпеки: сайти, код, домен, пошта і комп'ютери. Зараз уже вмію "
        "перевіряти сайти, пошту й домени, а також залежності, секрети, код (SAST) і конфігурації (IaC) у папці вашого проєкту, і "
        "пояснюю знахідки простими словами. Нічого не ламаю: на сайтах дивлюся лише те, що бачить "
        "звичайний відвідувач (активні перевірки — тільки за записаним дозволом власника), а код "
        "лише читаю.\n\n"
        "Напишіть, наприклад: «перевір мій сайт example.com», «перевір пошту example.com швидко» "
        "або «перевір папку D:\\work\\shop».",
        "I am an open security auditor for websites, code, domains, mail and computers. Right now I "
        "can check websites, mail and domains, plus dependencies, secrets, code (SAST) and infrastructure configs (IaC) in your project folder, "
        "and explain findings in plain words. I never break anything: on websites I only look at "
        "what any visitor sees (active checks require the owner's written permission), and code is "
        "read-only.\n\n"
        "Try: “check my site example.com”, “check mail for example.com quickly” or "
        "“check folder D:\\work\\shop”.",
    ),
    "ask_target": (
        "Яку адресу перевірити? Наприклад: example.com або https://shop.example.com",
        "Which address should I check? For example: example.com or https://shop.example.com",
    ),
    "ask_mail": (
        "Який домен пошти перевірити? Наприклад: example.com (те, що після @ в адресі).",
        "Which mail domain should I check? For example: example.com (the part after @).",
    ),
    "confirm_q": ("Запускаю?", "Shall I start?"),
    "started": (
        "Запускаю. Хід перевірки видно на екрані «Хід перевірки»; зупинити можна будь-коли.",
        "Starting. Progress is on the “Progress” screen; you can stop at any moment.",
    ),
    "nothing_to_confirm": (
        "Поки немає запланованої перевірки. Напишіть, що перевірити — наприклад, «перевір example.com».",
        "There is no planned scan yet. Tell me what to check, e.g. “check example.com”.",
    ),
    "cancelled": ("Добре, скасовано. Що перевірити?", "OK, cancelled. What should I check?"),
    "busy": (
        "Зараз уже йде перевірка. Дочекайтеся результату або натисніть «Зупинити».",
        "A scan is already running. Wait for the result or press “Stop”.",
    ),
    "stopping": ("Зупиняю перевірку…", "Stopping the scan…"),
    "not_running": ("Зараз нічого не виконується.", "Nothing is running right now."),
    "too_many": (
        f"За один раз можу перевірити до {MAX_TARGETS} адрес. Розділіть, будь ласка, на кілька перевірок.",
        f"I can check up to {MAX_TARGETS} addresses at once. Please split them into several scans.",
    ),
    "ask_folder": (
        "Яку папку проєкту перевірити? Напишіть повний шлях, наприклад D:\\work\\shop "
        "(шлях з пробілами — у лапках). Я лише читаю файли: нічого не запускаю й не змінюю.",
        "Which project folder should I check? Give the full path, e.g. D:\\work\\shop (quote "
        "paths with spaces). I only read files: nothing is run or changed.",
    ),
    "code_pc_only": (
        "Папку проєкту можна перевірити лише на самому комп'ютері, де вона лежить: з телефона "
        "перевірки локальних файлів не запускаю.",
        "Project folders can only be checked on the computer itself: I don't start local file "
        "checks from a phone.",
    ),
    "code_and_site": (
        "Сайт і папку перевіряю окремо. Спершу — {targets}; папку ({paths}) напишіть наступним "
        "повідомленням: «перевір папку …».",
        "Sites and folders are checked separately. First {targets}; send the folder ({paths}) in "
        "your next message: “check folder …”.",
    ),
    "quote_hint": (
        'Якщо в шляху є пробіли — візьміть його в лапки: "D:\\My Projects\\shop".',
        'If the path contains spaces, put it in quotes: "D:\\My Projects\\shop".',
    ),
    "consent_ask": (
        "{text}\n\nДозволити?",
        "{text}\n\nAllow?",
    ),
    "consent_done": (
        "Згоду на {service} записано (відкликати — у «Налаштуваннях» або `audit deps consent {sid} "
        "--revoke`). Ось оновлений план.",
        "Consent for {service} recorded (revoke in Settings or with `audit deps consent {sid} "
        "--revoke`). Here is the updated plan.",
    ),
    "consent_declined": (
        "Добре, без онлайн-запитів. План лишається таким:",
        "OK, no online requests. The plan stays as is:",
    ),
    "host_later": (
        "Перевірка цього комп'ютера (порти, оновлення, шифрування, брандмауер) з'явиться в етапі 7. "
        "Поки що можу перевірити сайт, пошту й домен або папку проєкту.",
        "Checks of this computer arrive in stage 7. For now I can check a website, a mail domain or a "
        "project folder.",
    ),
    "image_later": (
        "Перевірку самих Docker-образів (шарів і пакетів у них) ще не зроблено. Dockerfile і "
        "docker-compose у папці проєкту вже перевіряю — напишіть «перевір папку …». Також можу "
        "перевірити сайт, пошту й домен.",
        "Scanning Docker images themselves (layers and packages) is not done yet. Dockerfile and "
        'docker-compose in a project folder are already checked — write "check folder …". I can '
        "also check a website, a mail domain or a domain.",
    ),
    "need_report": (
        "Спершу потрібна перевірка — тоді зможу пояснити знахідки. Напишіть, що перевірити.",
        "I need a finished scan first. Tell me what to check.",
    ),
    "no_problems": (
        "У межах останньої перевірки проблем не знайдено — пояснювати нічого.",
        "The last scan found no problems — nothing to explain.",
    ),
    "bad_ref": (
        "Знахідки з номером {n} немає. Їх у звіті: {total}.",
        "There is no finding #{n}. Total: {total}.",
    ),
    "no_platform": (
        "Окремої інструкції для «{platform}» немає — ось загальна:",
        "No specific instructions for “{platform}” — here is the general one:",
    ),
    "permission_claim": (
        "Розумію. Але усна згода без запису не зараховується: активні перевірки вмикаються лише "
        "записаним дозволом власника — листом чи повідомленням, копію якого програма зберігає разом "
        "із SHA-256.\n\n"
        "Відкриваю майстер «Додати дозвіл»: він складе лист-запит українською та англійською, "
        "власнику достатньо відповісти «Дозволяю». Відповідь додасте на другому кроці.\n\n"
        "Поки дозволу немає, можу перевірити пасивно — так, як бачить будь-який відвідувач.",
        "Understood, but verbal consent without a record does not count: active checks are enabled "
        "only by the owner's written permission (an email or message stored with its SHA-256).\n\n"
        "Opening the “Add permission” wizard: it drafts a request letter in Ukrainian and English, "
        "and the owner just replies “I authorize”.\n\n"
        "Until then I can run a passive check — exactly what any visitor sees.",
    ),
    "permission_help": (
        "Пасивні перевірки (як звичайний відвідувач) дозволу не потребують. Цей комп'ютер "
        "(localhost) — теж. Безпечні активні перевірки інших сайтів — лише за записаним дозволом "
        "власника: програма складе лист-запит, власник відповідає «Дозволяю», а ви додаєте відповідь "
        "у «Дозволи → Додати дозвіл» (або `audit permit add`). Дозвіл діє лише на вказані адреси, "
        "у вказані дати й з указаною інтенсивністю; відкликати його можна будь-коли.",
        "Passive checks need no permission, and neither does this computer (localhost). Safe active "
        "checks of other sites require the owner's written permission: the tool drafts a request "
        "letter, the owner replies “I authorize”, and you add the reply under “Permissions → Add "
        "permission” (or `audit permit add`). It covers only the listed addresses, dates and intensity.",
    ),
    "private_confirmed": (
        "Записую підтвердження: {hosts} — ваша мережа. Ось оновлений план.",
        "Noted: {hosts} is your network. Here is the updated plan.",
    ),
    "pc_only": (
        "Це можна зробити лише на самому комп'ютері: з телефона не підтверджують «це моя мережа» "
        "і не додають дозволів власників.",
        "This can only be done on the computer itself: the phone can't confirm a network as yours "
        "or add owner permissions.",
    ),
    "no_private_pending": (
        "Зараз немає приватних адрес, які чекають підтвердження.",
        "No private addresses are waiting for confirmation right now.",
    ),
    "wizard_terminal": (
        "У терміналі майстер — це дві команди:\n"
        '1) `audit permit letter {targets} --name "Ваше ім\'я" --contact ваша@пошта` — лист-запит;\n'
        '2) `audit permit add {targets} --evidence відповідь.eml --grantor-name "Ім\'я власника" '
        '--emergency "телефон" --by "Ваше ім\'я"` — додати відповідь власника.',
        "In the terminal the wizard is two commands:\n"
        '1) `audit permit letter {targets} --name "Your name" --contact you@mail` — request letter;\n'
        '2) `audit permit add {targets} --evidence reply.eml --grantor-name "Owner" '
        '--emergency "phone" --by "Your name"` — add the owner\'s reply.',
    ),
    "unknown": (
        "Не зовсім зрозумів. Можна так: «перевір example.com», «перевір пошту example.com», "
        "«поясни простіше», «як виправити для nginx», «що першим».",
        "I didn't quite get that. Try: “check example.com”, “check mail example.com”, "
        "“explain simpler”, “how to fix for nginx”, “what first”.",
    ),
    "pending_hint": ("Запустити заплановану перевірку?", "Start the planned scan?"),
    "finished": (
        "Повний звіт — на екрані «Результат». Можу пояснити будь-яку знахідку: «поясни 1», "
        "«як виправити для nginx», «що першим».",
        "The full report is on the “Result” screen. Ask me: “explain 1”, “how to fix for nginx”, "
        "“what first”.",
    ),
    "priorities": ("Що виправити першим:", "What to fix first:"),
    "impact": ("Чим загрожує", "Why it matters"),
    "how_to_fix": ("Як виправити", "How to fix"),
    "for_platform": ("для {platform}", "for {platform}"),
}

_LABELS: dict[str, tuple[str, str]] = {
    "yes_scan": ("Так, перевірити", "Yes, start"),
    "cancel": ("Скасувати", "Cancel"),
    "passive": ("Лише пасивно", "Passive only"),
    "quick": ("Швидко", "Quick"),
    "deep": ("Глибше", "Deeper"),
    "mail_only": ("Лише пошта і DNS", "Mail & DNS only"),
    "how_permit": ("Як отримати дозвіл", "How to get permission"),
    "add_permit": ("Додати дозвіл", "Add permission"),
    "private_ok": ("Так, це моя мережа", "Yes, it's my network"),
    "open_result": ("Відкрити результат", "Open result"),
    "what_first": ("Що першим?", "What first?"),
    "simpler": ("Поясни простіше", "Explain simpler"),
    "short": ("Коротко", "Short"),
    "simple": ("Просто", "Simple"),
    "technical": ("Технічно", "Technical"),
    "fix": ("Як виправити", "How to fix"),
    "explain_n": ("Поясни {n}", "Explain {n}"),
    "fix_n": ("Виправити {n}", "Fix {n}"),
    "ex_site": ("Перевір сайт google.com", "Check google.com"),
    "ex_mail": ("Перевір пошту google.com", "Check mail for google.com"),
    "stop": ("Зупинити", "Stop"),
    "ex_code": ("Перевір папку проєкту", "Check a project folder"),
    "allow_osv": ("Дозволити OSV.dev", "Allow OSV.dev"),
    "consent_yes": ("Погоджуюсь", "I agree"),
    "consent_no": ("Без онлайн-запитів", "No online requests"),
}


class Conversation:
    def __init__(
        self,
        planner: Planner,
        *,
        parser: RequestParser | None = None,
        explainer: Explainer | None = None,
    ) -> None:
        self.planner = planner
        self.parser = parser or RuleBasedParser()
        self.explainer = explainer or TemplateExplainer()
        self.history: list[Turn] = []
        self.lang: Lang = "uk"
        self.scanning = False
        self.pending_request: ScanRequest | None = None
        self._wizard_targets: list[str] = []
        self.pending_plan: ScanPlan | None = None
        self.confirmed_plan: ScanPlan | None = None
        self.last_report: ScanReport | None = None
        self._awaiting_target: ScanRequest | None = None  # «перевір мій сайт» без адреси
        self._focus: int | None = None  # номер знахідки, про яку щойно говорили
        # Запит прийшов з телефона (доступ у домашній мережі). Тоді «це моя мережа» й майстер
        # дозволів недоступні: такі рішення людина ухвалює лише за самим комп'ютером.
        self._from_phone = False

    # --- публічний API -------------------------------------------------------------

    def handle(self, text: str, *, from_phone: bool = False) -> Reply:
        parsed = self.parser.parse(text)
        if parsed.raw:
            self.lang = parsed.language
        self._log("user", parsed.raw)
        self._from_phone = from_phone
        try:
            return self._respond(self._dispatch(parsed))
        finally:
            self._from_phone = False

    def handle_action(
        self, action_id: str, label: str | None = None, *, from_phone: bool = False
    ) -> Reply:
        """Натискання кнопки. Невідомі id ігноруються (відповідь «не зрозумів»)."""
        self._log("user", label or action_id)
        self._from_phone = from_phone
        try:
            return self._respond(self._action(action_id))
        finally:
            self._from_phone = False

    def greet(self) -> Reply:
        return self._respond(self._intro())

    def propose(self, request: ScanRequest) -> Reply:
        """Запропонувати план (напр., «Перевірити ще раз» з історії) — запуск лише після «Так»."""
        return self._respond(self._plan_reply(request))

    def take_confirmed_plan(self) -> ScanPlan | None:
        """Забрати підтверджений план для запуску (одноразово)."""
        plan, self.confirmed_plan = self.confirmed_plan, None
        return plan

    def scan_started(self) -> None:
        self.scanning = True

    def scan_finished(self, report: ScanReport | None, error: str | None = None) -> Reply:
        self.scanning = False
        if report is None:
            return self._respond(Reply(text=error or "Перевірку не вдалося завершити."))
        self.last_report = report
        self._focus = None
        lines = [self.explainer.executive_summary(report)]
        problems = self._problems()
        if problems:
            lines.append("")
            lines.append(self._t("priorities"))
            for f in self.explainer.prioritize(problems)[:3]:
                lines.append(f"{self._number(f)}. {f.title} — {f.summary}")
        lines += ["", self._t("finished")]
        actions = [Action(id="open:result", label=self._l("open_result"), primary=True)]
        if problems:
            actions += [
                Action(id="priority", label=self._l("what_first")),
                Action(id="explain:simple", label=self._l("simpler")),
            ]
        return self._respond(Reply(text="\n".join(lines), actions=actions, open_screen="result"))

    # --- маршрутизація --------------------------------------------------------------

    def _dispatch(self, p: ParsedRequest) -> Reply:
        intent = p.intent
        if intent is Intent.PERMISSION_CLAIM:
            return self._permission_claim(p)
        if intent is Intent.STOP:
            return self._stop()
        if intent is Intent.CONFIRM:
            return self._confirm()
        if intent is Intent.CANCEL:
            return self._cancel()
        if intent is Intent.EXPLAIN:
            return self._explain(p.finding_ref, p.level or ExplainLevel.SIMPLE)
        if intent is Intent.FIX:
            return self._fix(p.finding_ref, p.platform)
        if intent is Intent.PRIORITY:
            return self._priorities()
        if intent is Intent.PERMISSION_HELP:
            return self._permission_help()
        if intent is Intent.PRIVATE_OK:
            return self._private_ok()
        if intent is Intent.SCAN:
            return self._scan(p)
        if intent is Intent.MODIFY:
            return self._modify(p)
        if intent in (Intent.GREETING, Intent.HELP):
            return self._intro()
        if self._awaiting_target is not None:
            return Reply(text=self._t("ask_target"))
        if self.pending_request is not None:
            return Reply(text=self._t("pending_hint"), actions=self._plan_actions())
        return Reply(text=self._t("unknown"), actions=self._examples())

    def _phone_touches_code_plan(self) -> bool:
        """Телефон не змінює й не запускає план перевірки папки (навіть створений на комп'ютері)."""
        req = self.pending_request
        return self._from_phone and req is not None and req.kind is TargetKind.CODE

    def _action(self, action_id: str) -> Reply:
        name, _, arg = action_id.partition(":")
        if self._phone_touches_code_plan() and name not in ("cancel", "open", "stop", "priority"):
            return Reply(text=self._t("code_pc_only"))
        if name == "confirm":
            return self._confirm()
        if name == "cancel":
            return self._cancel()
        if name == "stop":
            return self._stop()
        if name == "priority":
            return self._priorities()
        if name == "permit_help":
            return self._permission_help()
        if name == "wizard":
            return self._wizard()
        if name == "private_ok":
            return self._private_ok()
        if name == "open" and arg in ("result", "progress", "permits", "history"):
            return Reply.model_validate({"text": "", "open_screen": arg})
        if name == "start":  # картки швидкого старту
            return self._quick_start(arg)
        if name == "consent" and arg in ("osv", "depsdev"):
            return self._consent_ask(arg)
        if name == "consent_yes" and arg in ("osv", "depsdev"):
            return self._consent_grant(arg)
        if name == "consent_no":
            return self._consent_declined()
        if name == "passive" and self.pending_request is not None:
            return self._plan_reply(self.pending_request.model_copy(update={"passive_only": True}))
        if name == "mail_only" and self.pending_request is not None:
            return self._plan_reply(
                self.pending_request.model_copy(update={"kind": TargetKind.MAIL_DOMAIN})
            )
        if (
            name == "intensity"
            and self.pending_request is not None
            and arg in Intensity.__members__.values()
        ):
            return self._plan_reply(
                self.pending_request.model_copy(update={"intensity": Intensity(arg)})
            )
        if name == "explain" and arg in ExplainLevel.__members__.values():
            return self._explain(None, ExplainLevel(arg))
        if name == "explain_n" and arg.isdigit():
            return self._explain(int(arg), ExplainLevel.SIMPLE)
        if name == "fix":
            return self._fix(None, arg or None)
        if name == "fix_n" and arg.isdigit():
            return self._fix(int(arg), None)
        if name == "example" and arg == "code":
            return self._quick_start("code")
        if name == "example" and arg in ("site", "mail"):
            text = "перевір сайт google.com" if arg == "site" else "перевір пошту google.com"
            return self._dispatch(self.parser.parse(text))
        return Reply(text=self._t("unknown"), actions=self._examples())

    # --- сценарії ------------------------------------------------------------------

    def _intro(self) -> Reply:
        return Reply(text=self._t("intro"), actions=self._examples())

    def _quick_start(self, card: str) -> Reply:
        if card == "code":
            if self._from_phone:
                return Reply(text=self._t("code_pc_only"))
            self._awaiting_target = ScanRequest(targets=[], kind=TargetKind.CODE)
            return Reply(text=self._t("ask_folder"))
        if card == "host":
            return Reply(text=self._t("host_later"), actions=self._examples())
        kind = TargetKind.MAIL_DOMAIN if card == "mail" else TargetKind.WEB
        self._awaiting_target = ScanRequest(targets=[], kind=kind)
        return Reply(text=self._t("ask_mail" if kind is TargetKind.MAIL_DOMAIN else "ask_target"))

    def _scan(self, p: ParsedRequest) -> Reply:
        if self.scanning:
            return Reply(text=self._t("busy"), actions=[Action(id="stop", label=self._l("stop"))])
        if p.kind is TargetKind.HOST:
            return Reply(text=self._t("host_later"), actions=self._examples())
        if p.kind is TargetKind.IMAGE:
            return Reply(text=self._t("image_later"), actions=self._examples())
        base = self._awaiting_target
        wants_code = p.kind is TargetKind.CODE or (
            bool(p.paths)
            and not p.targets
            and (p.kind is None or (base is not None and base.kind is TargetKind.CODE))
        )
        if wants_code and not p.targets:
            return self._scan_code(p)
        if p.paths and p.targets:
            note = self._t("code_and_site", targets=", ".join(p.targets), paths=", ".join(p.paths))
        else:
            note = ""

        kind: TargetKind
        if p.kind in (TargetKind.WEB, TargetKind.MAIL_DOMAIN):
            kind = p.kind
        else:
            kind = base.kind if base is not None else TargetKind.WEB
        intensity = p.intensity or (base.intensity if base is not None else Intensity.STANDARD)
        passive = p.passive_only or (base.passive_only if base is not None else False)

        if not p.targets:
            self._awaiting_target = ScanRequest(
                targets=[], kind=kind, intensity=intensity, passive_only=passive
            )
            return Reply(
                text=self._t("ask_mail" if kind is TargetKind.MAIL_DOMAIN else "ask_target")
            )
        if len(p.targets) > MAX_TARGETS:
            return Reply(text=self._t("too_many"))
        self._awaiting_target = None
        reply = self._plan_reply(
            ScanRequest(targets=p.targets, kind=kind, intensity=intensity, passive_only=passive)
        )
        if note:
            reply.text = note + "\n\n" + reply.text
        return reply

    def _scan_code(self, p: ParsedRequest) -> Reply:
        """«Перевір папку D:\\work\\shop»: лише читання, лише на самому комп'ютері."""
        if self._from_phone:
            return Reply(text=self._t("code_pc_only"))
        base = self._awaiting_target
        intensity = p.intensity or (base.intensity if base is not None else Intensity.STANDARD)
        if not p.paths:
            self._awaiting_target = ScanRequest(
                targets=[], kind=TargetKind.CODE, intensity=intensity
            )
            return Reply(text=self._t("ask_folder"))
        if len(p.paths) > MAX_TARGETS:
            return Reply(text=self._t("too_many"))
        for path in p.paths:
            try:
                # У розмові — лише повний шлях: відносний залежав би від того, звідки запущено програму.
                parse_code_target(path, require_absolute=True)
            except ValueError as exc:
                self._awaiting_target = ScanRequest(
                    targets=[], kind=TargetKind.CODE, intensity=intensity
                )
                hint = (
                    " " + self._t("quote_hint") if not p.raw.count('"') and "«" not in p.raw else ""
                )
                return Reply(text=str(exc) + hint)
        self._awaiting_target = None
        lower = p.raw.lower()
        vulns = "auto"
        if any(w in lower for w in ("офлайн", "offline", "без мережі", "без інтернету")):
            vulns = "offline"
        elif any(w in lower for w in ("онлайн", "online", "osv")):
            vulns = "online"
        return self._plan_reply(
            ScanRequest(targets=p.paths, kind=TargetKind.CODE, intensity=intensity, vulns=vulns)
        )

    # --- згода на онлайн-бази пакетів ------------------------------------------------

    def _consent_ask(self, sid: str) -> Reply:
        from sec_auditor.code.consent import consent_text

        if self._from_phone:
            return Reply(text=self._t("code_pc_only"))
        return Reply(
            text=self._t("consent_ask", text=consent_text(sid)),
            actions=[
                Action(id=f"consent_yes:{sid}", label=self._l("consent_yes"), primary=True),
                Action(id="consent_no", label=self._l("consent_no")),
            ],
        )

    def _consent_grant(self, sid: str) -> Reply:
        from sec_auditor.code.consent import SERVICES, ConsentStore

        if self._from_phone:
            return Reply(text=self._t("code_pc_only"))
        ConsentStore(self.planner.settings.data_dir).grant(sid, via="ui")
        req = self.pending_request
        if req is None or req.kind is not TargetKind.CODE:
            return Reply(
                text=self._t("consent_done", service=SERVICES[sid].name, sid=sid).split(".")[0]
                + "."
            )
        update = {"vulns": "online"} if sid == "osv" and req.vulns in ("auto", "online") else {}
        reply = self._plan_reply(req.model_copy(update=update))
        reply.text = (
            self._t("consent_done", service=SERVICES[sid].name, sid=sid) + "\n\n" + reply.text
        )
        return reply

    def _consent_declined(self) -> Reply:
        if self.pending_request is None:
            return Reply(text=self._t("cancelled"), actions=self._examples())
        reply = self._plan_reply(self.pending_request)
        reply.text = self._t("consent_declined") + "\n\n" + reply.text
        return reply

    def _modify(self, p: ParsedRequest) -> Reply:
        if self._phone_touches_code_plan():
            return Reply(text=self._t("code_pc_only"))
        update: dict[str, object] = {}
        if p.intensity is not None:
            update["intensity"] = p.intensity
        if p.passive_only:
            update["passive_only"] = True
        if self.pending_request is not None:
            return self._plan_reply(self.pending_request.model_copy(update=update))
        base = self._awaiting_target or ScanRequest(targets=[])
        self._awaiting_target = base.model_copy(update=update)
        return Reply(text=self._t("ask_target"))

    def _plan_reply(self, request: ScanRequest) -> Reply:
        try:
            plan = self.planner.build(request)
        except PlanError as exc:
            self.pending_request = self.pending_plan = None
            return Reply(text=str(exc), actions=self._examples())
        self.pending_request, self.pending_plan = request, plan
        text = plan.describe() + "\n\n" + self._t("confirm_q")
        return Reply(text=text, actions=self._plan_actions(), plan=PlanSummary.of(plan))

    def _plan_actions(self) -> list[Action]:
        actions = [Action(id="confirm", label=self._l("yes_scan"), primary=True)]
        req, plan = self.pending_request, self.pending_plan
        if req is not None and plan is not None:
            if req.intensity is not Intensity.QUICK:
                actions.append(Action(id="intensity:quick", label=self._l("quick")))
            if req.intensity in (Intensity.QUICK, Intensity.STANDARD):
                actions.append(Action(id="intensity:deep", label=self._l("deep")))
            if req.kind is TargetKind.WEB:
                actions.append(Action(id="mail_only", label=self._l("mail_only")))
            code = plan.targets[0].code if plan.targets else None
            if code is not None and code.vulns != "online" and req.vulns != "offline":
                # Онлайн-база вразливостей — лише зі згоди; кнопка відкриває текст згоди.
                actions.append(Action(id="consent:osv", label=self._l("allow_osv")))
            if plan.pending_private:  # приватна мережа: одне коротке підтвердження
                actions.append(Action(id="private_ok", label=self._l("private_ok")))
            elif any(n.startswith("Активні перевірки") for n in plan.notes):
                # Активні перевірки вимкнено — немає дозволу: пропонуємо майстер.
                actions.append(Action(id="wizard", label=self._l("add_permit")))
        actions.append(Action(id="cancel", label=self._l("cancel")))
        return actions

    def _confirm(self) -> Reply:
        if self.scanning:
            return Reply(text=self._t("busy"))
        if self.pending_request is None:
            return Reply(text=self._t("nothing_to_confirm"), actions=self._examples())
        if self._from_phone and self.pending_request.kind is TargetKind.CODE:
            # План перевірки папки міг бути створений на комп'ютері — але «Так» з телефона
            # однаково не запускає читання папки: це лише на самому комп'ютері.
            return Reply(text=self._t("code_pc_only"))
        try:
            # План перебудовуємо в момент підтвердження: дозволи чи межі могли змінитися.
            plan = self.planner.build(self.pending_request)
        except PlanError as exc:
            self.pending_request = self.pending_plan = None
            return Reply(text=str(exc))
        self.confirmed_plan = plan
        self.pending_request = self.pending_plan = None
        return Reply(
            text=self._t("started"),
            start_scan=True,
            open_screen="progress",
            plan=PlanSummary.of(plan),
            actions=[Action(id="stop", label=self._l("stop"))],
        )

    def _cancel(self) -> Reply:
        self.pending_request = self.pending_plan = None
        self._awaiting_target = None
        return Reply(text=self._t("cancelled"), actions=self._examples())

    def _stop(self) -> Reply:
        if not self.scanning:
            return Reply(text=self._t("not_running"))
        return Reply(text=self._t("stopping"), stop_scan=True)

    def _permission_claim(self, p: ParsedRequest) -> Reply:
        """«Мені дозволили» запускає майстер, але НІКОЛИ не вмикає активний режим словами."""
        text = self._t("permission_claim")
        targets = p.targets[:MAX_TARGETS]
        if targets:
            self._wizard_targets = targets
        if targets and not self.scanning:
            # Пропонуємо САМЕ пасивний план — незалежно від того, що просили.
            kind = p.kind if p.kind in (TargetKind.WEB, TargetKind.MAIL_DOMAIN) else TargetKind.WEB
            reply = self._plan_reply(
                ScanRequest(
                    targets=targets, kind=kind, intensity=Intensity.STANDARD, passive_only=True
                )
            )
            reply.text = text + "\n\n" + reply.text
            reply.actions = [a for a in reply.actions if a.id != "wizard"]
            reply.actions.insert(1, Action(id="wizard", label=self._l("add_permit")))
        else:
            reply = Reply(text=text, actions=[Action(id="wizard", label=self._l("add_permit"))])
        reply.open_screen = "permit_wizard"
        reply.wizard_targets = list(self._wizard_targets)
        return reply

    def _permission_help(self) -> Reply:
        return Reply(
            text=self._t("permission_help"),
            actions=[Action(id="wizard", label=self._l("add_permit"), primary=True)],
        )

    def _wizard(self) -> Reply:
        if self._from_phone:
            return Reply(text=self._t("pc_only"))
        # Цілі з поточного плану (якщо є) або з фрази «мені дозволили перевірити ...».
        targets = list(self.pending_request.targets) if self.pending_request else []
        targets = targets or list(self._wizard_targets)
        return Reply(text="", open_screen="permit_wizard", wizard_targets=targets[:MAX_TARGETS])

    def _private_ok(self) -> Reply:
        """Підтвердження «це моя мережа» — лише для адрес, які САМЕ ЗАРАЗ на нього чекають."""
        if self._from_phone:
            return Reply(text=self._t("pc_only"))
        req, plan = self.pending_request, self.pending_plan
        if req is None or plan is None or not plan.pending_private:
            return Reply(text=self._t("no_private_pending"))
        hosts = sorted(set(req.confirmed_private) | set(plan.pending_private))
        reply = self._plan_reply(req.model_copy(update={"confirmed_private": hosts}))
        reply.text = (
            self._t("private_confirmed", hosts=", ".join(plan.pending_private))
            + "\n\n"
            + reply.text
        )
        return reply

    # --- пояснення знахідок ---------------------------------------------------------

    def _problems(self) -> list[Finding]:
        if self.last_report is None:
            return []
        return [f for f in self.last_report.all_findings() if f.severity is not Severity.INFO]

    def _number(self, finding: Finding) -> int:
        """Номер як у таблиці звіту (HTML і термінал нумерують у порядку `all_findings`)."""
        findings = self.last_report.all_findings() if self.last_report else []
        return findings.index(finding) + 1

    def _pick(self, ref: int | None) -> Finding | Reply:
        """Знахідка, про яку питають: за номером, поточна в розмові або найважливіша.

        Якщо вибрати не можна — повертає готову відповідь з поясненням.
        """
        if self.last_report is None:
            return Reply(text=self._t("need_report"), actions=self._examples())
        findings = self.last_report.all_findings()
        if ref is not None:
            if not 1 <= ref <= len(findings):
                return Reply(text=self._t("bad_ref", n=ref, total=len(findings)))
            return findings[ref - 1]
        if self._focus is not None and self._focus <= len(findings):
            return findings[self._focus - 1]
        problems = self._problems()
        if not problems:
            return Reply(text=self._t("no_problems"))
        return self.explainer.prioritize(problems)[0]

    def _explain(self, ref: int | None, level: ExplainLevel) -> Reply:
        finding = self._pick(ref)
        if isinstance(finding, Reply):
            return finding
        n = self._number(finding)
        self._focus = n
        text = (
            f"**{n}. {finding.title}** ({finding.severity.label})\n"
            f"{self.explainer.explain(finding, level)}\n\n"
            f"**{self._t('impact')}:** {finding.impact}"
        )
        actions = [
            Action(id=f"explain:{lv.value}", label=self._l(lv.value))
            for lv in ExplainLevel
            if lv is not level
        ]
        actions.append(Action(id=f"fix_n:{n}", label=self._l("fix"), primary=True))
        return Reply(text=text, actions=actions)

    def _fix(self, ref: int | None, platform: str | None) -> Reply:
        finding = self._pick(ref)
        if isinstance(finding, Reply):
            return finding
        n = self._number(finding)
        self._focus = n
        used, instructions = self.explainer.fix(finding, platform)
        lines = [f"**{n}. {finding.title}** — {self._t('how_to_fix').lower()}"]
        if platform and used != platform:
            lines.append(self._t("no_platform", platform=PLATFORM_LABELS.get(platform, platform)))
        elif used != "generic":
            lines.append(self._t("for_platform", platform=PLATFORM_LABELS.get(used, used)) + ":")
        lines.append(instructions)
        others = [k for k in finding.remediation if k not in ("generic", used)]
        actions = [Action(id=f"fix:{k}", label=PLATFORM_LABELS.get(k, k)) for k in others]
        return Reply(text="\n".join(lines), actions=actions)

    def _priorities(self) -> Reply:
        if self.last_report is None:
            return Reply(text=self._t("need_report"), actions=self._examples())
        problems = self._problems()
        if not problems:
            return Reply(text=self._t("no_problems"))
        ordered = self.explainer.prioritize(problems)[:5]
        lines = [self._t("priorities")]
        lines += [
            f"{self._number(f)}. {f.title} ({f.severity.label}) — {f.summary}" for f in ordered
        ]
        first = self._number(ordered[0])
        actions = [
            Action(id=f"explain_n:{first}", label=self._l("explain_n", n=first)),
            Action(id=f"fix_n:{first}", label=self._l("fix_n", n=first), primary=True),
        ]
        return Reply(text="\n".join(lines), actions=actions)

    # --- службове ----------------------------------------------------------------

    def _examples(self) -> list[Action]:
        return [
            Action(id="example:site", label=self._l("ex_site")),
            Action(id="example:mail", label=self._l("ex_mail")),
            Action(id="example:code", label=self._l("ex_code")),
        ]

    def _t(self, key: str, **params: object) -> str:
        uk, en = _T[key]
        return (en if self.lang == "en" else uk).format(**params)

    def _l(self, key: str, **params: object) -> str:
        uk, en = _LABELS[key]
        return (en if self.lang == "en" else uk).format(**params)

    def _log(
        self, role: Literal["user", "assistant"], text: str, reply: Reply | None = None
    ) -> None:
        self.history.append(
            Turn(
                role=role,
                text=text,
                ts=time.time(),
                actions=reply.actions if reply else [],
                plan=reply.plan if reply else None,
            )
        )
        del self.history[:-200]  # історія розмови обмежена — це не журнал аудиту

    def _respond(self, reply: Reply) -> Reply:
        if reply.text:
            self._log("assistant", reply.text, reply)
        return reply
