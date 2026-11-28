"""Спільний пропускний пункт для активних з'єднань із серверами домену (SMTP, AXFR).

Правило (розділ 1 ТЗ + уточнення користувача до етапу 4): такі з'єднання дозволені ЛИШЕ з
хостами, які ЯВНО входять у записаний дозвіл (для цього комп'ютера — `*.localhost`, для
приватної мережі — підтверджена адреса). MX чи NS стороннього провайдера, якого немає в
дозволі, пропускається: перевірка пише в звіт «хост належить третій стороні, не входить у
дозвіл», а мережевий шар однаково відмовить, навіть якщо перевірка помилиться.

Порядок перевірок перед з'єднанням:
1. режим перевірки — лише SAFE-ACTIVE (пасивна перевірка фізично не може відкрити SMTP/AXFR);
2. хост назвали власні записи цілі в потрібній ролі (SMTP — лише MX-хости, AXFR — лише
   NS-хости), і IP отримано з DNS саме для цього хоста;
3. IP відповідає класу імені (`address_fits`);
4. хост у зоні цілі або явно в дозволі, далі — `NetworkGuard.admit`: стоп, дозвіл на цей
   конкретний хост (політика питається щоразу), circuit breaker, бюджет.
"""

from __future__ import annotations

from sec_auditor.core.errors import ForbiddenAction, RequestRefused
from sec_auditor.core.scope import Scope
from sec_auditor.models import Mode
from sec_auditor.net.addr import address_fits
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.net.dns import DnsReferences
from sec_auditor.targets import normalize_host

ROLES = {"smtp": "MX", "axfr": "NS"}  # з ким дозволено говорити кожному виду з'єднання


def admit_service(
    scope: Scope,
    guard: NetworkGuard,
    references: DnsReferences,
    *,
    kind: str,
    host: str,
    ip: str,
    what: str,
    reason: RequestReason,
) -> None:
    host = normalize_host(host)

    def refuse(
        outcome: str, message: str, error: type[RequestRefused] = RequestRefused
    ) -> RequestRefused:
        guard.audit.record(
            "refused",
            net=kind,
            target=what,
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome=outcome,
        )
        return error(message)

    if reason.mode is not Mode.SAFE_ACTIVE:
        raise refuse(
            "not_active", f"{what}: {kind.upper()} — лише для активних перевірок", ForbiddenAction
        )
    role = ROLES.get(kind)
    if role is None:
        raise refuse("unknown_service", f"{what}: невідомий вид з'єднання", ForbiddenAction)
    if not references.named_as(host, role):
        raise refuse("not_referenced", f"{what}: хост не названо в {role}-записах цілі")
    if not references.knows_address(host, ip) or not address_fits(host, ip):
        raise refuse("address_mismatch", f"{what}: адресу не отримано з DNS цього хоста")
    explicit = guard.permissions.check_active(host, intensity=guard.intensity).allowed
    # Поза зоною цілі — лише якщо хост явно є в дозволі; інакше «поза межами» (OutOfScope).
    # У зоні цілі — далі admit однаково вимагає дозволу саме на цей хост.
    in_scope = scope.allows_dns_name(host) or explicit
    guard.admit(kind=kind, host=host, what=what, reason=reason, in_scope=in_scope)
