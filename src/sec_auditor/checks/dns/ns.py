"""NS: надлишковість DNS-серверів і lame delegation (сервер у списку, але зону не обслуговує).

* Один NS-сервер або всі в одній мережі /24 — збій одного провайдера чи DDoS вимикає домен
  повністю: сайт, пошта, усе (RFC 1034 §4.1, RFC 2182 радить ≥2 у різних мережах).
* Ім'я NS-сервера не існує (NXDOMAIN) — «висяча» делегація: якщо домен цього імені вільний,
  його може зареєструвати будь-хто й відповідати замість вас на всі DNS-запити.
* Lame delegation: сервер є в NS, але на пряме питання про SOA зони відповідає не як
  авторитетний (без прапорця AA), відмовою чи мовчанням. Частина запитів до домену тоді
  гальмує або не вдається.

Прямий запит SOA до NS-сервера зони — це рівно те, що робить кожен рекурсивний резолвер,
тож перевірка пасивна. Лише один запит на сервер, лише до серверів із NS-записів самої цілі.
"""

from __future__ import annotations

import ipaddress

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    MAX_NS_HOSTS,
    answer_evidence,
    confirm_dns,
    connectable,
    has_mail_domain,
    host_addresses,
    mail_domain,
    ns_hosts,
)
from sec_auditor.core.errors import CheckFailed
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Intensity, Severity
from sec_auditor.targets import Target, TargetKind, mail_domain_for, organizational_domain


def same_network(addresses: list[str]) -> bool:
    """Усі IPv4-адреси в одній мережі /24 (і їх щонайменше дві)."""
    networks = {
        ipaddress.ip_network(f"{ip}/24", strict=False)
        for ip in addresses
        if ipaddress.ip_address(ip).version == 4
    }
    return len(networks) == 1 and len(addresses) >= 2


@register
class NsCheck(Check):
    id = "dns.ns"
    name = "NS — DNS-сервери домену"
    category = Category.MAIL
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи DNS-серверів домену кілька, чи вони існують і чи справді обслуговують зону"
    why_safe = (
        "Читаю NS-записи й адреси серверів, а потім ставлю кожному NS-серверу домену одне "
        "звичайне питання про SOA зони — так само робить будь-який DNS-резолвер."
    )
    codes = ("DNS-NS-SINGLE", "DNS-NS-SAME-NETWORK", "DNS-NS-DANGLING", "DNS-NS-LAME")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        plan = [
            PlannedRequest("dns", f"DNS NS {domain} і A серверів (до {MAX_NS_HOSTS})", "які NS")
        ]
        if intensity.rank >= Intensity.STANDARD.rank:
            plan.append(
                PlannedRequest(
                    "dns",
                    f"SOA {domain} напряму кожному NS-серверу (по одному запиту)",
                    "чи сервер справді обслуговує зону (lame delegation)",
                )
            )
        return plan

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        ctx.step(f"Читаю NS-записи {domain}")
        answer, hosts = await ns_hosts(ctx, domain)
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати NS {domain}: {answer.error}")
        if answer.status == "nxdomain":
            raise CheckFailed(f"домену {domain} не існує (NXDOMAIN)")
        if not hosts:
            org = organizational_domain(domain)
            ctx.limit(f"NS: {domain} не є окремою зоною — DNS-сервери визначає зона {org}")
            return
        evidence = [answer_evidence(answer)]
        base = {"domain": domain, "servers": ", ".join(hosts)}
        if len(hosts) < 2:
            second = await confirm_dns(ctx, domain, "NS", lambda rs: len(rs) < 2)
            ctx.add(
                "DNS-NS-SINGLE",
                location=domain,
                evidence=[*evidence, *([second] if second else [])],
                params=base,
            )
        all_addresses: list[str] = []
        resolved: dict[str, list[str]] = {}
        for host in hosts[:MAX_NS_HOSTS]:
            addresses, answers = await host_addresses(ctx, host, domain, ipv6=False)
            if not addresses and answers[0].status == "nxdomain":
                ctx.add(
                    "DNS-NS-DANGLING",
                    location=domain,
                    evidence=[*evidence, answer_evidence(answers[0])],
                    params={**base, "server": host, "name": host},
                )
                continue
            resolved[host] = addresses
            all_addresses += addresses
        if len(hosts) > MAX_NS_HOSTS:
            ctx.limit(f"NS: перевірено перші {MAX_NS_HOSTS} з {len(hosts)} серверів")
        if len(resolved) >= 2 and same_network(all_addresses):
            ctx.add(
                "DNS-NS-SAME-NETWORK",
                location=domain,
                evidence=evidence,
                params={**base, "addresses": ", ".join(sorted(set(all_addresses)))},
            )
        if ctx.intensity.rank < Intensity.STANDARD.rank:
            return
        if not ctx.has_direct_dns:
            ctx.limit("NS: прямі запити до DNS-серверів у цьому запуску вимкнено")
            return
        healthy: list[str] = []
        for host, addresses in resolved.items():
            candidates = connectable(host, addresses)
            if not candidates:
                ctx.limit(
                    f"NS {host}: адреса не відповідає імені сервера — пряме питання пропущено"
                )
                continue
            ip = candidates[0]
            soa = await ctx.dns_at(host, ip, domain, "SOA", f"чи обслуговує {host} зону {domain}")
            if soa.ok and soa.authoritative:
                healthy.append(host)
                continue
            if soa.status == "timeout":
                problem = "сервер не відповідає"
            elif soa.ok:
                problem = "відповідає, але не як авторитетний сервер зони (немає прапорця AA)"
            else:
                problem = f"відповідь {soa.rcode or soa.status} замість SOA зони"
            ctx.add(
                "DNS-NS-LAME",
                location=domain,
                evidence=[
                    *evidence,
                    answer_evidence(soa, f"SOA {domain} @ {host} ({ip}): {problem}"),
                ],
                params={**base, "server": host, "name": host, "problem": problem},
            )
        if healthy:
            ctx.ok(f"NS-сервери авторитетно обслуговують зону: {', '.join(healthy)}")
