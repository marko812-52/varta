"""Висячі CNAME (subdomain takeover): домен цілі вказує на сторонній ресурс, якого вже немає.

Як це працює (пасивно, лише DNS-запити про сам домен цілі й сторінка, яку вже завантажено):
1. CNAME-запис для хоста цілі (і його варіанта з www).
2. A-запис для того самого хоста. Якщо CNAME є, а ланцюжок закінчується NXDOMAIN — запис «висить».
   Другий незалежний резолвер лише відсіює хибні спрацювання (якщо резолвери не згодні —
   висновку не робимо).
3. Якщо CNAME веде на відомий хостинг і сторінка показує його типову помилку «сайту не існує» —
   це теж ознака.

Рівень доказу — ЗАВЖДИ «Виявлено» (рішення етапу 4): довести, що піддомен можна захопити,
можна лише спробувавши зайняти ресурс, а це вже атака. Ми НІКОЛИ не реєструємо й не
«захоплюємо» ресурс. Піддомени, яких немає в межах перевірки, не перебираємо (поширені
піддомени поштового домену дивиться `dns.dangling`).
"""

from __future__ import annotations

from dataclasses import dataclass

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.mail.common import has_mail_domain
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Confidence, Evidence, EvidenceLevel, Intensity, Severity
from varta.targets import Target, TargetKind


@dataclass(frozen=True)
class Provider:
    name: str
    suffixes: tuple[str, ...]
    fingerprint: str | None  # текст сторінки «ресурсу не існує» (None — лише NXDOMAIN)


# Відомі сервіси, де «забутий» CNAME можна перехопити (за спільнотою can-i-take-over-xyz).
PROVIDERS: tuple[Provider, ...] = (
    Provider("GitHub Pages", ("github.io",), "There isn't a GitHub Pages site here"),
    Provider("Heroku", ("herokuapp.com", "herokudns.com", "herokussl.com"), "No such app"),
    Provider("Amazon S3", ("s3.amazonaws.com", "amazonaws.com"), "NoSuchBucket"),
    Provider(
        "Microsoft Azure",
        (
            "azurewebsites.net",
            "cloudapp.net",
            "cloudapp.azure.com",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azureedge.net",
        ),
        None,
    ),
    Provider("Shopify", ("myshopify.com",), "Sorry, this shop is currently unavailable"),
    Provider("Fastly", ("fastly.net",), "Fastly error: unknown domain"),
    Provider("Pantheon", ("pantheonsite.io",), "The gods are wise"),
    Provider("Surge.sh", ("surge.sh",), "project not found"),
    Provider("Bitbucket", ("bitbucket.io",), "Repository not found"),
    Provider("Read the Docs", ("readthedocs.io",), "unknown to Read the Docs"),
    Provider("Zendesk", ("zendesk.com",), "Help Center Closed"),
)


def provider_for(name: str) -> Provider | None:
    name = name.rstrip(".").lower()
    for provider in PROVIDERS:
        if any(name == s or name.endswith(f".{s}") for s in provider.suffixes):
            return provider
    return None


@register
class DanglingCnameCheck(Check):
    id = "web.takeover"
    name = "Висячі CNAME (subdomain takeover)"
    category = Category.WEB
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.WEB})
    description = "чи не вказує домен на сторонній сервіс, якого вже не існує"
    why_safe = (
        "Лише DNS-запити про сам домен цілі та аналіз уже завантаженої сторінки. Нічого не "
        "реєструю і не «захоплюю»."
    )
    codes = ("WEB-DANGLING-CNAME",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host):  # IP-адреса чи localhost: CNAME-записів немає
            return []
        return [
            PlannedRequest(
                "dns", f"CNAME і A для {target.host} та www-варіанта", "чи не висить CNAME"
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        if not has_mail_domain(ctx.host):
            raise CheckSkipped(
                "Ціль — IP-адреса або localhost, CNAME-записів у неї немає", applicable=False
            )
        ctx.step("Перевіряю, куди вказують CNAME-записи домену")
        body = ""
        observations = await ctx.page_observations()
        if observations:
            body = observations[0].text()
        clean: list[str] = []
        for host in sorted(ctx.scan.scope.hosts):
            cname = await ctx.dns(host, "CNAME", f"дізнатися, куди вказує {host}")
            if not cname.ok or not cname.records:
                continue
            destination = cname.records[0].rstrip(".").lower()
            provider = provider_for(destination)
            evidence = [
                Evidence(
                    source=cname.source,
                    summary=f"{host} CNAME → {destination}",
                    request_ids=[cname.request_id],
                )
            ]
            answer = await ctx.dns(host, "A", f"перевірити, чи існує те, на що вказує {host}")
            dangling = answer.status == "nxdomain"
            if dangling:
                evidence.append(
                    Evidence(
                        source=answer.source,
                        summary=f"{host} A → NXDOMAIN: ресурсу {destination} не існує",
                        request_ids=[answer.request_id],
                    )
                )
                if ctx.has_secondary_dns:
                    again = await ctx.dns(
                        host, "A", "підтвердити іншим резолвером", via="secondary"
                    )
                    if again.status == "nxdomain":
                        evidence.append(
                            Evidence(
                                source=again.source,
                                summary=f"інший резолвер: {host} A → NXDOMAIN",
                                request_ids=[again.request_id],
                            )
                        )
                    else:
                        dangling = False  # резолвери не згодні — не робимо висновку
                        ctx.limit(f"{host}: резолвери не згодні щодо {destination} — пропускаю")
                        continue
            fingerprint_seen = (
                provider is not None
                and provider.fingerprint is not None
                and host == ctx.host
                and provider.fingerprint.lower() in body.lower()
            )
            if fingerprint_seen and observations:
                evidence.append(
                    Evidence(
                        source=observations[0].source,
                        summary=f"сторінка показує помилку {provider.name if provider else ''}: "
                        "«ресурсу не існує»",
                        request_ids=[observations[0].request_id],
                    )
                )
            if not dangling and not fingerprint_seen:
                clean.append(host)
                continue
            ctx.add(
                "WEB-DANGLING-CNAME",
                location=host,
                evidence=evidence,
                params={
                    "host": host,
                    "destination": destination,
                    "provider": provider.name if provider else "сторонній сервіс",
                },
                confidence=Confidence.MEDIUM if provider is None else Confidence.HIGH,
                level=EvidenceLevel.DETECTED,  # без спроби зайняти ресурс — не вище «Виявлено»
            )
        if clean:
            ctx.ok(f"CNAME-записи ведуть на робочі ресурси: {', '.join(clean)}")
        ctx.limit("Інші піддомени не перебиралися — перевірено лише ціль і її www-варіант")
