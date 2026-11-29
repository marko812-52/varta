"""Сховище дозволів у теці `permits/` (вона в .gitignore: там персональні дані власників).

Структура:
    permits/
      journal.jsonl              — журнал дій: додано, відкликано (лише дописується)
      p-20261128-a1b2c3/
        permit.json              — запис Authorization з хешем
        evidence.eml             — копія доказу (байт у байт)

Сховище перечитує файли, якщо вони змінились (за часом зміни й розміром), — тож
відкликання з іншого вікна чи терміналу діє на вже запущений скан одразу.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from sec_auditor.permits.evidence import (
    EvidenceRejected,
    ParsedEvidence,
    assess,
    parse_evidence,
)
from sec_auditor.permits.model import (
    PERMIT_ID_RE,
    Authorization,
    EvidenceRecord,
    PermitDraft,
    PermitStatus,
    new_permit_id,
    parse_exclusions,
)


class PermitNotFound(KeyError):
    pass


@dataclass
class _Cached:
    stamp: tuple[int, ...]  # mtime/size дозволу, доказу й журналу
    auth: Authorization | None
    evidence_ok: bool
    error: str | None = None


def _stat(path: Path) -> tuple[int, int]:
    try:
        st = path.stat()
    except FileNotFoundError:
        return (0, -1)
    return (st.st_mtime_ns, st.st_size)


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


def _safe_name(name: str | None) -> str | None:
    if not name:
        return None
    base = os.path.basename(name.replace("\\", "/"))
    return "".join(ch for ch in base if ch.isprintable())[:120] or None


class PermitStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, _Cached] = {}
        self._lock = threading.Lock()
        self._revoked: dict[str, tuple[str, str | None]] = {}
        self._revoked_stamp: tuple[int, int] | None = None

    # --- запис ------------------------------------------------------------------

    def preview(
        self, data: bytes, filename: str | None, targets: list[str]
    ) -> tuple[ParsedEvidence, Any]:
        """Аналіз доказу БЕЗ збереження — для кроку 2 майстра."""
        parsed = parse_evidence(data, filename)
        return parsed, assess(parsed, targets)

    def add(
        self,
        draft: PermitDraft,
        evidence: bytes,
        evidence_name: str | None,
        *,
        now: datetime | None = None,
    ) -> Authorization:
        parsed = parse_evidence(evidence, evidence_name)
        assessment = assess(parsed, draft.targets)
        if parsed.text is not None and not assessment.consent_words:
            # Текст прочитано, а згоди в ньому немає (немає слів згоди, є заперечення або це наш
            # власний лист-запит) — такий запис не є дозволом. Знайдено під час ручного проходу
            # майстра: відповідь «ну ок, напевно» ставала чинним дозволом. PDF і скріншоти програма
            # не читає — там рішення лишається за користувачем (з попередженням).
            raise EvidenceRejected(
                "У тексті відповіді немає згоди власника: "
                + " ".join(assessment.warnings[:3])
                + " Дозвіл не збережено — попросіть власника відповісти явно («Дозволяю …»)."
            )
        now = now or datetime.now(UTC)
        excluded_hosts, excluded_paths = parse_exclusions(draft.exclusions)
        permit_id = new_permit_id(now)
        while (self.root / permit_id).exists():
            permit_id = new_permit_id(now)
        file_name = f"evidence.{parsed.extension}"
        # Дату заповнює валідатор PermitDraft. Явна перевірка замість assert: assert зникає
        # у зібраній версії з `python -O`, а дозвіл без кінцевої дати недопустимий.
        if draft.valid_to is None:
            raise ValueError("Не вказано, до якої дати діє дозвіл")
        auth = Authorization(
            id=permit_id,
            created_at=now,
            requested_by=draft.requested_by.strip(),
            grantor=draft.grantor,
            organization=draft.organization.strip(),
            targets=draft.targets,
            valid_from=draft.valid_from,
            valid_to=draft.valid_to,
            max_intensity=draft.max_intensity,
            excluded_hosts=excluded_hosts,
            excluded_paths=excluded_paths,
            emergency_contact=draft.emergency_contact.strip(),
            evidence=EvidenceRecord(
                kind=parsed.kind,
                file=file_name,
                original_name=_safe_name(evidence_name),
                sha256=hashlib.sha256(evidence).hexdigest(),
                size=len(evidence),
                assessment=assessment,
            ),
            user_attested=draft.user_attested,
        ).seal()
        folder = self.root / permit_id
        folder.mkdir(parents=True, exist_ok=False)
        (folder / file_name).write_bytes(evidence)
        self._write(auth)
        self._journal(
            "added",
            permit=auth.id,
            targets=auth.targets,
            valid_from=auth.valid_from.isoformat(),
            valid_to=auth.valid_to.isoformat(),
            evidence_sha256=auth.evidence.sha256,
            record_sha256=auth.record_sha256,
            strength=assessment.strength,
        )
        return auth

    def revoke(
        self, permit_id: str, reason: str = "", *, now: datetime | None = None
    ) -> Authorization:
        auth = self.get(permit_id)
        if auth.revoked_at is None:
            auth.revoked_at = now or datetime.now(UTC)
            auth.revoke_reason = reason.strip()[:300] or None
            self._write(auth)
            self._journal("revoked", permit=auth.id, reason=auth.revoke_reason)
        return auth

    def _write(self, auth: Authorization) -> None:
        path = self.root / auth.id / "permit.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(auth.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, path)  # атомарна заміна: скан ніколи не побачить «пів файлу»

    def _journal(self, event: str, **data: Any) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        line = json.dumps(
            {"ts": datetime.now(UTC).isoformat(timespec="seconds"), "event": event, **data},
            ensure_ascii=False,
        )
        with (self.root / "journal.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    # --- читання ----------------------------------------------------------------

    def _revocations(self) -> dict[str, tuple[str, str | None]]:
        """Відкликання з журналу: id → (час, причина).

        Журнал — друге джерело правди: якщо хтось зітре `revoked_at` у permit.json, дозвіл однаково
        лишиться відкликаним. (Від свідомого редагування ще й журналу це не захищає — див. ETHICS.md.)
        """
        journal = self.root / "journal.jsonl"
        stamp = _stat(journal)
        if stamp != self._revoked_stamp:
            revoked: dict[str, tuple[str, str | None]] = {}
            try:
                lines = journal.read_text(encoding="utf-8").splitlines()
            except OSError:
                lines = []
            for line in lines:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if (
                    isinstance(record, dict)
                    and record.get("event") == "revoked"
                    and isinstance(record.get("permit"), str)
                ):
                    reason = record.get("reason")
                    revoked.setdefault(
                        record["permit"],
                        (str(record.get("ts", "")), reason if isinstance(reason, str) else None),
                    )
            self._revoked, self._revoked_stamp = revoked, stamp
        return self._revoked

    def _load(self, folder: Path) -> _Cached:
        permit_path = folder / "permit.json"
        p_stamp = _stat(permit_path)
        j_stamp = _stat(self.root / "journal.jsonl")
        cached = self._cache.get(folder.name)
        if cached is not None:
            evidence_name = cached.auth.evidence.file if cached.auth else ""
            e_stamp = _stat(folder / evidence_name) if evidence_name else (0, -1)
            if cached.stamp == (*p_stamp, *e_stamp, *j_stamp):
                return cached
        try:
            auth = Authorization.model_validate_json(permit_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            entry = _Cached(
                (*p_stamp, 0, -1, *j_stamp),
                None,
                False,
                f"не вдалося прочитати: {type(exc).__name__}",
            )
        else:
            revoked = self._revocations().get(auth.id)
            if revoked is not None and auth.revoked_at is None:
                when, reason = revoked
                try:
                    revoked_at = datetime.fromisoformat(when)
                except ValueError:
                    revoked_at = datetime.now(UTC)
                auth = auth.model_copy(update={"revoked_at": revoked_at, "revoke_reason": reason})
            evidence_path = folder / auth.evidence.file
            stamp = (*p_stamp, *_stat(evidence_path), *j_stamp)
            digest = _sha256_file(evidence_path)
            entry = _Cached(stamp, auth, digest == auth.evidence.sha256 and auth.id == folder.name)
        self._cache[folder.name] = entry
        return entry

    def entries(self) -> list[tuple[Authorization, bool]]:
        """Усі дозволи разом з ознакою «копія доказу ціла»."""
        if not self.root.is_dir():
            return []
        with self._lock:
            result = []
            for folder in sorted(self.root.iterdir(), reverse=True):
                if folder.is_dir() and PERMIT_ID_RE.match(folder.name):
                    entry = self._load(folder)
                    if entry.auth is not None:
                        result.append((entry.auth, entry.evidence_ok))
            return result

    def list(self) -> list[Authorization]:
        return [auth for auth, _ in self.entries()]

    def get(self, permit_id: str) -> Authorization:
        if not PERMIT_ID_RE.match(permit_id):
            raise PermitNotFound(permit_id)
        folder = self.root / permit_id
        if not (folder / "permit.json").is_file():
            raise PermitNotFound(permit_id)
        with self._lock:
            entry = self._load(folder)
        if entry.auth is None:
            raise PermitNotFound(permit_id)
        return entry.auth

    def evidence_ok(self, permit_id: str) -> bool:
        with self._lock:
            return self._load(self.root / permit_id).evidence_ok

    def status(self, auth: Authorization, today: date | None = None) -> PermitStatus:
        return auth.status(today or date.today(), evidence_ok=self.evidence_ok(auth.id))

    def evidence_path(self, auth: Authorization) -> Path:
        return self.root / auth.id / auth.evidence.file
