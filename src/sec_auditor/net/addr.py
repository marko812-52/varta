"""Адреси й порти для прямих з'єднань (DNS-сервери зони, SMTP, AXFR).

Два запобіжники, спільні для всіх таких з'єднань:

* `address_fits` — адреса, отримана з DNS, має відповідати «класу» імені. Ім'я `*.localhost`
  мусить вести на цей комп'ютер (loopback), публічне ім'я — на публічну адресу. Інакше
  публічний домен міг би через свої DNS-записи «направити» перевірку на ваш роутер чи
  сам комп'ютер (на кшталт DNS rebinding), а `*.localhost` — кудись в інтернет.
* `service_port` — нестандартні порти (lab/ слухає 15353 і 2525, бо 53 і 25 потребують прав
  адміністратора) застосовуються ЛИШЕ до loopback-адрес. До реальних серверів — тільки
  стандартні порти 53 і 25.
"""

from __future__ import annotations

import ipaddress

from sec_auditor.targets import HostClass, classify_host, normalize_host

STANDARD_PORTS = {"dns": 53, "smtp": 25}


def address_fits(host: str, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        host_class = classify_host(normalize_host(host))
    except ValueError:
        return False
    if host_class is HostClass.LOCAL:
        return addr.is_loopback
    if host_class is HostClass.PRIVATE:
        # Приватна адреса як ім'я хоста (IP-літерал) — з'єднуємось лише з нею самою.
        return str(addr) == normalize_host(host)
    return addr.is_global


def service_port(service: str, ip: str, loopback_ports: dict[str, int]) -> int:
    standard = STANDARD_PORTS[service]
    try:
        loopback = ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return standard
    return loopback_ports.get(service, standard) if loopback else standard
