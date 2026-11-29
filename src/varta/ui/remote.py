"""Доступ до інтерфейсу з телефона в домашній мережі. Типово ВИМКНЕНО.

Інтерфейс керує сканером, тож відкривати його в мережу — ризик. Тому:

* **Вмикається лише на самому комп'ютері** (запит через 127.0.0.1 з токеном сесії). З телефона
  увімкнути, вимкнути чи схвалити пристрій неможливо.
* **Спарювання в два кроки.** Телефон вводить 6-значний код з екрана комп'ютера, а потім
  комп'ютер окремо підтверджує саме цей пристрій (ім'я, IP і контрольне число на обох екранах).
  Код діє 5 хвилин і лише для одного пристрою; після 5 хибних спроб він анулюється, а новий
  можна створити тільки на комп'ютері — тож перебирати мільйон варіантів немає як.
* **Окремий токен на кожен пристрій** з обмеженим строком (8 годин), прив'язаний до IP. На сервері
  зберігається лише SHA-256 токена. Відкликати можна будь-коли.
* **Автовимкнення**: через 30 хвилин без активності або через 4 години після ввімкнення. Вимкнення
  стирає всі пристрої — наступного разу спарювання з нуля.
* **Лише приватні адреси IPv4** (10.x, 172.16–31.x, 192.168.x) — і для комп'ютера, і для телефона.
* З телефона недоступні дозволи власників (там персональні дані), налаштування й підтвердження
  «це моя мережа» — лише перегляд, запуск перевірок у межах наявних підстав і зупинка.

Чесне обмеження: у домашній мережі інтерфейс працює по HTTP без шифрування, тож інші пристрої
тієї самої Wi-Fi-мережі технічно можуть бачити трафік. Інтерфейс про це попереджає.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

PAIR_CODE_TTL_S = 5 * 60
MAX_PAIR_ATTEMPTS = 5
PAIR_REQUEST_TTL_S = 3 * 60
DEVICE_TTL_S = 8 * 3600
IDLE_OFF_S = 30 * 60
MAX_ON_S = 4 * 3600
MAX_DEVICES = 3
MAX_PENDING = 3
MAX_NAME_LEN = 40

LAN_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
WIFI_WARNING = (
    "У домашній мережі інтерфейс працює по HTTP без шифрування: інші пристрої цієї ж Wi-Fi-мережі "
    "технічно можуть бачити трафік. Вмикайте лише вдома, не в публічних мережах."
)


class PairError(Exception):
    """Спарювання відхилено. Текст — для людини."""


def is_lan_address(ip: str | None) -> bool:
    """Лише приватні адреси IPv4 домашньої мережі (не loopback, не публічні, не IPv6)."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.version == 4 and any(addr in net for net in LAN_NETWORKS)


def detect_lan_ip() -> str | None:
    """IP цього комп'ютера в домашній мережі або None.

    `connect()` для UDP не надсилає жодного пакета — лише дізнається, через який інтерфейс ОС
    відправляла б трафік. 192.0.2.1 — документаційна адреса (RFC 5737), нікуди не веде.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            ip = str(probe.getsockname()[0])
        except OSError:
            return None
    return ip if is_lan_address(ip) else None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _clean_name(name: str) -> str:
    cleaned = "".join(ch for ch in name if ch.isprintable()).strip()
    return cleaned[:MAX_NAME_LEN] or "Телефон"


@dataclass
class Device:
    id: str
    name: str
    ip: str
    user_agent: str
    token_hash: str
    created: float
    expires: float
    last_seen: float

    def view(self, now: float) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "ip": self.ip,
            "user_agent": self.user_agent[:120],
            "expires_in_s": max(0, int(self.expires - now)),
            "last_seen_s": max(0, int(now - self.last_seen)),
        }


@dataclass
class PairRequest:
    id: str
    secret_hash: str
    name: str
    ip: str
    user_agent: str
    check: str  # контрольне число: однакове на телефоні й на комп'ютері
    created: float
    state: str = "pending"  # pending | approved | denied
    token: str | None = None  # віддається телефону ОДИН раз, потім стирається

    def view(self, now: float) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "ip": self.ip,
            "user_agent": self.user_agent[:120],
            "check": self.check,
            "age_s": int(now - self.created),
        }


@dataclass
class RemoteAccess:
    clock: Callable[[], float] = time.monotonic
    enabled: bool = False
    lan_ip: str | None = None
    port: int | None = None
    code: str | None = None
    code_expires: float = 0.0
    attempts: int = 0
    enabled_at: float = 0.0
    last_activity: float = 0.0
    off_reason: str | None = None
    devices: dict[str, Device] = field(default_factory=dict)
    pending: dict[str, PairRequest] = field(default_factory=dict)

    # --- керування (лише з комп'ютера) ------------------------------------------------------

    def enable(self, lan_ip: str, port: int) -> None:
        if not is_lan_address(lan_ip):
            raise PairError("Адреса комп'ютера не схожа на домашню мережу — доступ не вмикаю")
        now = self.clock()
        self.enabled, self.lan_ip, self.port = True, lan_ip, port
        self.enabled_at = self.last_activity = now
        self.off_reason = None
        self.new_code()

    def disable(self, reason: str) -> None:
        self.enabled = False
        self.lan_ip = self.port = self.code = None
        self.devices.clear()
        self.pending.clear()
        self.off_reason = reason

    def new_code(self) -> str:
        # secrets, а не random: код — це захист від сусідів у мережі.
        self.code = f"{secrets.randbelow(10**6):06d}"
        self.code_expires = self.clock() + PAIR_CODE_TTL_S
        self.attempts = 0
        return self.code

    def approve(self, request_id: str) -> None:
        request = self._pending(request_id)
        if len(self.devices) >= MAX_DEVICES:
            raise PairError(f"Уже підключено {MAX_DEVICES} пристрої — відкличте один")
        now = self.clock()
        token = secrets.token_urlsafe(32)
        device = Device(
            id=secrets.token_hex(6),
            name=request.name,
            ip=request.ip,
            user_agent=request.user_agent,
            token_hash=_hash(token),
            created=now,
            expires=now + DEVICE_TTL_S,
            last_seen=now,
        )
        self.devices[device.id] = device
        request.state, request.token = "approved", token
        self.code = None  # код одноразовий: наступний пристрій — з новим кодом
        self.last_activity = now

    def deny(self, request_id: str) -> None:
        self._pending(request_id).state = "denied"

    def revoke(self, device_id: str) -> bool:
        return self.devices.pop(device_id, None) is not None

    def brief(self) -> dict[str, Any]:
        """Коротко для /api/state: чи ввімкнено й чи хтось чекає підтвердження."""
        pending = sum(r.state == "pending" for r in self.pending.values())
        return {"enabled": self.enabled, "devices": len(self.devices), "pending": pending}

    def tick(self) -> str | None:
        """Автовимкнення. Повертає причину, якщо доступ щойно вимкнено."""
        if not self.enabled:
            return None
        now = self.clock()
        if now - self.enabled_at > MAX_ON_S:
            reason = "минуло 4 години з моменту ввімкнення"
        elif now - self.last_activity > IDLE_OFF_S:
            reason = "30 хвилин без активності"
        else:
            for key, device in list(self.devices.items()):
                if now > device.expires:
                    del self.devices[key]
            for key, request in list(self.pending.items()):
                if now - request.created > PAIR_REQUEST_TTL_S:
                    del self.pending[key]
            return None
        self.disable(reason)
        return reason

    # --- з телефона ----------------------------------------------------------------------------

    def request_pairing(
        self, code: str, name: str, ip: str, user_agent: str
    ) -> tuple[str, str, str]:
        """(id запиту, секрет для опитування, контрольне число)."""
        if not self.enabled:
            raise PairError("Доступ з телефона вимкнено")
        if not is_lan_address(ip):
            raise PairError("Підключатися можна лише з домашньої мережі")
        now = self.clock()
        if self.code is None or now > self.code_expires:
            raise PairError("Код застарів — оновіть його на комп'ютері")
        if not secrets.compare_digest(code.strip().encode(), self.code.encode()):
            self.attempts += 1
            if self.attempts >= MAX_PAIR_ATTEMPTS:
                # Не новий код, а жодного: інакше сусід міг би перебирати по 5 спроб безкінечно.
                self.code = None
                raise PairError("Забагато хибних спроб — створіть новий код на комп'ютері")
            raise PairError("Неправильний код")
        active = [r for r in self.pending.values() if r.state == "pending"]
        if len(active) >= MAX_PENDING:
            raise PairError("Забагато запитів очікують підтвердження")
        secret = secrets.token_urlsafe(24)
        request = PairRequest(
            id=secrets.token_hex(6),
            secret_hash=_hash(secret),
            name=_clean_name(name),
            ip=ip,
            user_agent=user_agent[:300],
            check=f"{secrets.randbelow(100):02d}",
            created=now,
        )
        self.pending[request.id] = request
        self.last_activity = now
        return request.id, secret, request.check

    def poll(self, request_id: str, secret: str) -> dict[str, Any]:
        request = self.pending.get(request_id)
        if request is None or not secrets.compare_digest(_hash(secret), request.secret_hash):
            return {"state": "expired"}
        if request.state == "approved" and request.token is not None:
            token, request.token = request.token, None
            del self.pending[request_id]
            return {"state": "approved", "token": token}
        if request.state == "denied":
            del self.pending[request_id]
        return {"state": request.state}

    def device_for(self, token: str, ip: str | None) -> Device | None:
        if not self.enabled or not token:
            return None
        digest = _hash(token)
        now = self.clock()
        for device in self.devices.values():
            if secrets.compare_digest(digest, device.token_hash):
                if now > device.expires or device.ip != ip:
                    return None
                device.last_seen = self.last_activity = now
                return device
        return None

    # --- для інтерфейсу на комп'ютері ------------------------------------------------------------

    def status(self, *, available_ip: str | None) -> dict[str, Any]:
        now = self.clock()
        data: dict[str, Any] = {
            "enabled": self.enabled,
            "available": available_ip is not None,
            "warning": WIFI_WARNING,
            "off_reason": self.off_reason,
            "limits": {
                "device_hours": DEVICE_TTL_S // 3600,
                "idle_minutes": IDLE_OFF_S // 60,
                "max_hours": MAX_ON_S // 3600,
                "max_devices": MAX_DEVICES,
            },
        }
        if not self.enabled:
            return data
        data.update(
            {
                "url": f"http://{self.lan_ip}:{self.port}/pair",
                "code": self.code if self.code and now <= self.code_expires else None,
                "code_expires_in_s": max(0, int(self.code_expires - now)) if self.code else 0,
                "auto_off_in_s": max(
                    0,
                    int(min(self.enabled_at + MAX_ON_S, self.last_activity + IDLE_OFF_S) - now),
                ),
                "devices": [d.view(now) for d in self.devices.values()],
                "pending": [r.view(now) for r in self.pending.values() if r.state == "pending"],
            }
        )
        return data

    def _pending(self, request_id: str) -> PairRequest:
        request = self.pending.get(request_id)
        if request is None or request.state != "pending":
            raise PairError("Запит не знайдено або він уже оброблений")
        return request
