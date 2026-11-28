"""MX (RFC 5321, RFC 7505): куди доставляється пошта домену.

Перевіряємо лише DNS: чи є MX, чи не вказує він на IP-адресу чи CNAME (стандарт це забороняє),
чи існують імена серверів («висячий» MX — пошта губиться, а якщо домен сервера згодом
звільниться, хтось інший зможе отримувати ваші листи), і чи не веде публічний домен на
приватну адресу. До самих поштових серверів пасивна перевірка не звертається.
"""

from __future__ import annotations

import ipaddress

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    MAX_MX_HOSTS,
    answer_evidence,
    confirm_dns,
    has_mail_domain,
    host_addresses,
    in_zone,
    mail_domain,
    mx_records,
    shared_dns,
)
from sec_auditor.core.errors import CheckFailed
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Intensity, Severity
from sec_auditor.targets import HostClass, Target, TargetKind, classify_host, is_ip, mail_domain_for


@register
class MxCheck(Check):
    id = "mail.mx"
    name = "MX — поштові сервери домену"
    category = Category.MAIL
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи коректні MX-записи й чи існують поштові сервери, на які вони вказують"
    why_safe = "Лише DNS-запити MX і адрес серверів із цих записів. До серверів не звертаюсь."
    codes = (
        "MAIL-MX-MISSING",
        "MAIL-MX-SINGLE",
        "MAIL-MX-DANGLING",
        "MAIL-MX-INVALID",
        "MAIL-MX-PRIVATE-IP",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest("dns", f"DNS MX {domain}", "знайти поштові сервери"),
            PlannedRequest(
                "dns", f"DNS A/AAAA серверів із MX (до {MAX_MX_HOSTS})", "чи існують ці сервери"
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        ctx.step(f"Читаю MX-записи {domain}")
        answer, mx = await mx_records(ctx, domain)
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати MX {domain}: {answer.error}")
        evidence = [answer_evidence(answer)]
        if answer.status == "nxdomain":
            raise CheckFailed(f"домену {domain} не існує (NXDOMAIN)")
        if not mx:
            second = await confirm_dns(ctx, domain, "MX", lambda rs: not rs)
            evidence += [second] if second else []
            ctx.add(
                "MAIL-MX-MISSING", location=domain, evidence=evidence, params={"domain": domain}
            )
            return
        if any(m.is_null for m in mx):
            if len(mx) == 1:
                ctx.ok(f"{domain} явно не приймає пошту (null MX, RFC 7505)")
                return
            ctx.add(
                "MAIL-MX-INVALID",
                location=domain,
                evidence=evidence,
                params={
                    "domain": domain,
                    "host": ".",
                    "name": ".",
                    "problem": "null MX («.») разом з іншими MX — стандарт цього не дозволяє",
                },
            )
        real = [m for m in mx if not m.is_null]
        if len(real) == 1:
            ctx.add(
                "MAIL-MX-SINGLE",
                location=domain,
                evidence=evidence,
                params={"domain": domain, "host": real[0].host},
            )
        public_domain = classify_host(domain) is HostClass.PUBLIC
        healthy: list[str] = []
        for record in real[:MAX_MX_HOSTS]:
            host = record.host
            params = {"domain": domain, "host": host, "name": host}
            if is_ip(host):
                ctx.add(
                    "MAIL-MX-INVALID",
                    location=domain,
                    evidence=evidence,
                    params={**params, "problem": "MX вказує на IP-адресу, а має — на ім'я хоста"},
                )
                continue
            if in_zone(host, domain):
                cname = await shared_dns(ctx, host, "CNAME", f"чи не є {host} псевдонімом (CNAME)")
                if cname.ok and cname.records:
                    ctx.add(
                        "MAIL-MX-INVALID",
                        location=domain,
                        evidence=[*evidence, answer_evidence(cname)],
                        params={
                            **params,
                            "problem": f"{host} — CNAME на {cname.records[0].rstrip('.')}; "
                            "MX має вказувати на ім'я з A/AAAA (RFC 2181 §10.3)",
                        },
                    )
            addresses, answers = await host_addresses(ctx, host, domain)
            if not addresses:
                if all(a.status == "nxdomain" for a in answers):
                    ctx.add(
                        "MAIL-MX-DANGLING",
                        location=domain,
                        evidence=[*evidence, *(answer_evidence(a) for a in answers)],
                        params=params,
                    )
                elif any(a.status in ("timeout", "error") for a in answers):
                    ctx.limit(f"MX {host}: не вдалося отримати адресу сервера")
                else:
                    ctx.add(
                        "MAIL-MX-INVALID",
                        location=domain,
                        evidence=[*evidence, *(answer_evidence(a) for a in answers)],
                        params={**params, "problem": f"у {host} немає A чи AAAA-записів"},
                    )
                continue
            if public_domain:
                private = [ip for ip in addresses if not ipaddress.ip_address(ip).is_global]
                if private:
                    ctx.add(
                        "MAIL-MX-PRIVATE-IP",
                        location=domain,
                        evidence=[*evidence, *(answer_evidence(a) for a in answers if a.ok)],
                        params={**params, "addresses": ", ".join(private)},
                    )
                    continue
            healthy.append(host)
        if len(real) > MAX_MX_HOSTS:
            ctx.limit(f"MX: перевірено перші {MAX_MX_HOSTS} з {len(real)} серверів")
        if healthy:
            ctx.ok(f"MX-сервери існують і мають адреси: {', '.join(healthy)}")
