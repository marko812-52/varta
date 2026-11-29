"""Scope — межі дозволеного.

Хост або в scope, або ні — без «майже». Перевірку викликає САМ мережевий клієнт
перед кожним запитом (і перед кожним кроком редиректу), тож перевірка не може
«випадково» звернутися до стороннього сайту, CDN чи API.
"""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from sec_auditor.targets import Target, TargetKind, is_ip, mail_domain_for, normalize_host


def mta_sts_url(domain: str) -> str:
    """Єдина адреса політики MTA-STS (RFC 8461 §3.3) — фіксована, без редиректів."""
    return f"https://mta-sts.{domain}/.well-known/mta-sts.txt"


class Scope:
    def __init__(
        self,
        hosts: Iterable[str],
        *,
        dns_domains: Iterable[str] = (),
        excluded_hosts: Iterable[str] = (),
        excluded_paths: Iterable[str] = (),
        fixed_urls: Iterable[str] = (),
        local_paths: Iterable[str] = (),
    ) -> None:
        self.hosts = frozenset(normalize_host(h) for h in hosts)
        # Папки проєктів (перевірка коду): лише читання файлів. Мережевих хостів у такого scope
        # немає зовсім — будь-який HTTP/DNS/TLS-запит «до цілі» буде відхилено.
        self.local_paths = tuple(local_paths)
        # Окремі точні адреси поза хостами цілі, які стандарт робить частиною домену
        # (політика MTA-STS на mta-sts.<домен>). Дозволено лише ЦЕЙ шлях, без параметрів, і
        # жодні інші адреси того хоста; редирект із нього — вже інша адреса, тож відмова.
        self.fixed_urls = frozenset(fixed_urls)
        # DNS-зони: для них дозволено запитувати записи піддоменів (_dmarc.example.com тощо).
        # HTTP до цих піддоменів НЕ дозволено — тільки DNS.
        self.dns_domains = frozenset(normalize_host(d) for d in dns_domains)
        self.excluded_hosts = frozenset(normalize_host(h) for h in excluded_hosts)
        self.excluded_paths = tuple(p if p.startswith("/") else f"/{p}" for p in excluded_paths)

    def allows_host(self, host: str | None) -> bool:
        if not host:
            return False
        try:
            normalized = normalize_host(host)
        except ValueError:
            return False
        return normalized in self.hosts and normalized not in self.excluded_hosts

    def allows_url(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            hostname = parts.hostname
        except ValueError:
            return False
        if parts.scheme not in ("http", "https"):
            return False
        # Облікові дані в URL (user:pass@host) не передаємо ніколи.
        if parts.username or parts.password:
            return False
        if url in self.fixed_urls and hostname not in self.excluded_hosts:
            return True
        if not self.allows_host(hostname):
            return False
        path = parts.path or "/"
        for excluded in self.excluded_paths:
            prefix = excluded.rstrip("/")
            if path in (excluded, prefix) or path.startswith(f"{prefix}/"):
                return False
        return True

    def allows_dns_name(self, name: str) -> bool:
        try:
            normalized = normalize_host(name)
        except ValueError:
            return False
        zones = self.dns_domains | self.hosts
        return any(normalized == zone or normalized.endswith(f".{zone}") for zone in zones)

    @classmethod
    def for_target(cls, target: Target) -> Scope:
        """Типовий scope пасивного скану: сам хост і його варіант з/без `www.`."""
        if target.kind is TargetKind.CODE:
            if not target.path:
                raise ValueError("Scope для коду без папки не визначено")
            return cls((), local_paths=(target.path,))
        if not target.host:
            raise ValueError("Scope для цілі без хоста не визначено")
        host = target.host
        hosts = {host}
        dns: set[str] = set()
        fixed: set[str] = set()
        if not is_ip(host) and host != "localhost":
            hosts.add(host[4:] if host.startswith("www.") else f"www.{host}")
            dns.add(mail_domain_for(host))
            if target.kind is TargetKind.MAIL_DOMAIN:
                fixed.add(mta_sts_url(mail_domain_for(host)))
        return cls(hosts, dns_domains=dns, fixed_urls=fixed)

    def with_exclusions(self, hosts: Iterable[str], paths: Iterable[str]) -> Scope:
        """Копія scope з додатковими виключеннями (побажання власника з дозволу)."""
        return Scope(
            self.hosts,
            dns_domains=self.dns_domains,
            excluded_hosts=self.excluded_hosts | frozenset(hosts),
            excluded_paths=(*self.excluded_paths, *paths),
            fixed_urls=self.fixed_urls,
            local_paths=self.local_paths,
        )

    def describe(self) -> list[str]:
        fixed = [f"{u.removeprefix('https://')} (лише цей файл)" for u in sorted(self.fixed_urls)]
        local = [f"{p} (лише читання)" for p in self.local_paths]
        return sorted(self.hosts - self.excluded_hosts) + fixed + local
