"""Навчальний DNS-сервер стенду: зона `lab.localhost` зі свідомо поганими записами.

Слухає ЛИШЕ 127.0.0.1 (UDP і TCP на одному порту). Відповідає і як «резолвер» для сканера
(`--dns 127.0.0.1:15353`), і як авторитетний NS зони (прямі запити, AXFR). Усе, чого немає в
`RECORDS`, — NXDOMAIN: стенд нікуди в інтернет не ходить і нічого не пересилає.

Що навмисно погано (ключ відповідей — lab/README.md, розділ «Пошта і DNS»):
* SPF `?all` і застарілий `ptr`;
* DMARC `p=none`, звіти на чужий домен без його згоди;
* DKIM `selector1` — RSA 1024 біти, `selector2` — відкликаний (порожній `p=`);
* немає MTA-STS, TLS-RPT, CAA, DNSSEC; один NS-сервер;
* `shop.lab.localhost` — висячий CNAME на неіснуючий ресурс Azure;
* AXFR дозволено будь-кому (і в зоні є «внутрішній» запис, якого не повинно бути у звіті).
Пастки на хибні спрацювання: `docs` — CNAME на робочий сторонній ресурс, `blog` — CNAME
усередині зони, другий MX `mx.mailhost.test` — сторонній провайдер, якого немає в дозволі.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import struct
from collections import Counter
from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ZONE = "lab.localhost"
THIRD_PARTY = (
    "mailhost.test"  # «сторонній поштовий провайдер» (TEST-NET-адреси, не маршрутизуються)
)
SERVED_ZONES = (ZONE, THIRD_PARTY)
AXFR_SECRET = "secret-intranet-7f3a"  # мітка, яку тести шукають у звітах (її там бути не повинно)
TTL = 300
MAX_CNAME_CHAIN = 8


def _weak_dkim_key() -> str:
    """Публічний RSA-ключ 1024 біти (base64 SubjectPublicKeyInfo) — навмисно короткий."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 — навмисно слабкий ключ стенду
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode("ascii")


def lab_records(dkim_key: str | None = None) -> dict[tuple[str, str], list[str]]:
    z = ZONE
    key = dkim_key or _weak_dkim_key()
    return {
        (z, "SOA"): [f"ns1.{z}. hostmaster.{z}. 2026112801 3600 600 604800 300"],
        (z, "NS"): [f"ns1.{z}."],  # один NS — немає надлишковості
        (z, "A"): ["127.0.0.1"],
        (z, "MX"): [f"10 mail.{z}.", f"20 mx.{THIRD_PARTY}."],
        (z, "TXT"): ["v=spf1 a mx ptr ?all"],  # ?all нічого не забороняє, ptr — застарілий
        (f"_dmarc.{z}", "TXT"): ["v=DMARC1; p=none; rua=mailto:dmarc@reports.example"],
        (f"selector1._domainkey.{z}", "TXT"): [f"v=DKIM1; k=rsa; p={key}"],
        (f"selector2._domainkey.{z}", "TXT"): ["v=DKIM1; k=rsa; p="],  # відкликаний
        (f"ns1.{z}", "A"): ["127.0.0.1"],
        (f"mail.{z}", "A"): ["127.0.0.1"],
        (f"www.{z}", "A"): ["127.0.0.1"],
        (f"shop.{z}", "CNAME"): ["lab-shop-old.azurewebsites.net."],  # висить: ресурсу немає
        (f"docs.{z}", "CNAME"): [f"docs-site.{THIRD_PARTY}."],  # пастка: ресурс існує
        (f"blog.{z}", "CNAME"): [f"www.{z}."],  # пастка: псевдонім усередині зони
        # «Внутрішній» запис, який видно ЛИШЕ через AXFR. Тести перевіряють, що ні назва, ні
        # адреса не потрапляють у звіт чи аудит-лог: сканер рахує записи, а не зберігає їх.
        (f"{AXFR_SECRET}.{z}", "A"): ["10.13.37.5"],
        (THIRD_PARTY, "SOA"): [
            f"ns.{THIRD_PARTY}. hostmaster.{THIRD_PARTY}. 2026112801 3600 600 604800 300"
        ],
        (f"mx.{THIRD_PARTY}", "A"): ["192.0.2.25"],
        (f"docs-site.{THIRD_PARTY}", "A"): ["192.0.2.80"],
    }


def _txt(value: str) -> str:
    # TXT-рядок не довший за 255 байтів — довгі значення ріжемо на кілька рядків одного запису.
    chunks = [value[i : i + 255] for i in range(0, len(value), 255)] or [""]
    return " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"') + '"' for c in chunks)


@dataclass
class LabDns:
    """Логіка відповідей (без мережі) — щоб її можна було тестувати напряму."""

    records: dict[tuple[str, str], list[str]]
    allow_axfr: bool = True
    stats: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        self.records = {(n.lower().rstrip("."), t.upper()): v for (n, t), v in self.records.items()}
        self.names = {n for n, _ in self.records}

    def _rrset(self, name: str, rdtype: str) -> dns.rrset.RRset:
        values = self.records[(name, rdtype)]
        texts = [_txt(v) for v in values] if rdtype == "TXT" else values
        return dns.rrset.from_text(f"{name}.", TTL, "IN", rdtype, *texts)

    @staticmethod
    def _zone_of(name: str) -> str | None:
        return next((z for z in SERVED_ZONES if name == z or name.endswith(f".{z}")), None)

    def answer(self, query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query)
        response.flags |= dns.flags.RA
        if not query.question:
            response.set_rcode(dns.rcode.FORMERR)
            return response
        question = query.question[0]
        name = question.name.to_text(omit_final_dot=True).lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        self.stats[rdtype] += 1
        if self._zone_of(name):
            response.flags |= dns.flags.AA
        current = name
        for _ in range(MAX_CNAME_CHAIN):
            if (current, rdtype) in self.records:
                response.answer.append(self._rrset(current, rdtype))
                return response
            if rdtype != "CNAME" and (current, "CNAME") in self.records:
                response.answer.append(self._rrset(current, "CNAME"))
                current = self.records[(current, "CNAME")][0].rstrip(".").lower()
                continue
            break
        if current not in self.names:
            response.set_rcode(dns.rcode.NXDOMAIN)  # ім'я невідоме стенду (у т.ч. в інтернеті)
        return response  # ім'я є, але запису цього типу немає — NOERROR без відповіді

    def zone_transfer(self, query: dns.message.Message) -> list[dns.message.Message]:
        """AXFR: SOA, усі записи зони, SOA. Стенд навмисно віддає зону будь-кому."""
        question = query.question[0]
        zone = question.name.to_text(omit_final_dot=True).lower()
        self.stats["AXFR"] += 1
        response = dns.message.make_response(query)
        if not self.allow_axfr or zone != ZONE:
            response.set_rcode(dns.rcode.REFUSED)
            return [response]
        response.flags |= dns.flags.AA
        soa = self._rrset(ZONE, "SOA")
        response.answer.append(soa)
        for name, rdtype in sorted(self.records):
            if self._zone_of(name) == ZONE and rdtype != "SOA":
                response.answer.append(self._rrset(name, rdtype))
        response.answer.append(soa)
        return [response]


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, logic: LabDns) -> None:
        self.logic = logic
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        if isinstance(transport, asyncio.DatagramTransport):
            self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            query = dns.message.from_wire(data)
        except dns.exception.DNSException:
            return
        response = self.logic.answer(query)
        limit = max(512, query.payload) if query.edns >= 0 else 512
        try:
            wire = response.to_wire(max_size=limit)
        except dns.exception.TooBig:
            # Не влазить у UDP — ставимо TC, клієнт повторить запит через TCP.
            response.answer.clear()
            response.flags |= dns.flags.TC
            wire = response.to_wire()
        if self.transport is not None:
            self.transport.sendto(wire, addr)


class LabDnsServer:
    """UDP + TCP на 127.0.0.1. `port=0` — випадковий вільний порт (для тестів)."""

    def __init__(self, logic: LabDns, port: int = 15353, host: str = "127.0.0.1") -> None:
        if host != "127.0.0.1":
            raise ValueError("Навчальний DNS-сервер слухає лише 127.0.0.1")
        self.logic = logic
        self.host = host
        self.port = port
        self._udp: asyncio.BaseTransport | None = None
        self._tcp: asyncio.Server | None = None

    async def start(self) -> int:
        loop = asyncio.get_running_loop()
        # Спершу TCP, потім UDP на тому самому порту: Windows резервує цілі діапазони
        # TCP-портів (Hyper-V, WSL), тож випадковий UDP-порт часто не вдається відкрити для TCP.
        for _ in range(20):
            tcp = await asyncio.start_server(self._handle_tcp, self.host, self.port)
            port = tcp.sockets[0].getsockname()[1]
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _Udp(self.logic), local_addr=(self.host, port)
                )
            except OSError:
                tcp.close()
                await tcp.wait_closed()
                if self.port:
                    raise
                continue  # випадковий порт зайнятий для UDP — пробуємо інший
            self._tcp, self._udp, self.port = tcp, transport, port
            return port
        raise OSError("не вдалося знайти вільний порт для DNS-стенду")

    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                header = await reader.readexactly(2)
                (length,) = struct.unpack("!H", header)
                query = dns.message.from_wire(await reader.readexactly(length))
                if query.question and query.question[0].rdtype == dns.rdatatype.AXFR:
                    responses = self.logic.zone_transfer(query)
                else:
                    responses = [self.logic.answer(query)]
                for response in responses:
                    wire = response.to_wire()
                    writer.write(struct.pack("!H", len(wire)) + wire)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, dns.exception.DNSException):
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    async def close(self) -> None:
        if self._udp is not None:
            self._udp.close()
        if self._tcp is not None:
            self._tcp.close()
            await self._tcp.wait_closed()
