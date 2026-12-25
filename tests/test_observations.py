"""Невідомі й суперечливі спостереження. Лише синтетичні відповіді."""

from unittest.mock import Mock

from tests.conftest import FakeResolver, ScanHarness, codes
from varta.checks.mail.common import describe_txt
from varta.checks.mail.dmarc import dmarc_syntax_problems, parse_dmarc
from varta.checks.mail.spoofing import spoofing_verdict
from varta.checks.web.tls import TlsCheck
from varta.engine.context import CheckContext
from varta.models import Category, CheckStatus
from varta.net.dns import DnsAnswer
from varta.net.tls import TlsResult
from varta.targets import TargetKind
from varta.ui.server import UiState


def test_different_tls_results_never_mean_no_tls13() -> None:
    for first, second in (("TLSv1.2", "TLSv1.3"), ("TLSv1.3", "TLSv1.2")):
        ctx = Mock(spec=CheckContext)
        TlsCheck()._check_version(
            ctx, TlsResult(True, first), TlsResult(True, second), "example.test"
        )
        ctx.add.assert_not_called()
        ctx.ok.assert_called_once()
        assert first in ctx.limit.call_args.args[0] and second in ctx.limit.call_args.args[0]


def test_dmarc_test_mode_is_not_enforced() -> None:
    record = "v=DMARC1; p=reject; t=y; np=reject; psd=n"
    assert not dmarc_syntax_problems(record, parse_dmarc(record))
    assert spoofing_verdict(["v=spf1 -all"], [record])[0] == "частково"


async def test_dns_failure_is_not_missing(harness: ScanHarness) -> None:
    answer = DnsAnswer("mail.test", "TXT", "timeout")
    assert "не відповів" in describe_txt(answer, bool)
    harness.dns = FakeResolver({("_dmarc.example.test", "TXT"): "timeout"})
    report = await harness.run("example.test", kind=TargetKind.MAIL_DOMAIN)
    assert not codes(report).intersection({"MAIL-DMARC-MISSING", "MAIL-SPOOFABLE"})
    assert (
        next(c for c in report.checks if c.check_id == "mail.spoofing").status is CheckStatus.ERROR
    )


async def test_finished_jobs_are_bounded_and_history_survives(harness: ScanHarness) -> None:
    state = UiState(harness.settings, "test", harness.scanner)
    for _ in range(4):
        job = state.start(harness.plan("example.test", categories=[Category.WEB]))
        assert job.task
        await job.task
        assert job.report
    assert len(state.jobs) == 3
    assert len(state.history()) == 4
