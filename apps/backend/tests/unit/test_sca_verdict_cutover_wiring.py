# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The cutover wiring of stage 2b-12, without a database.

What this pins:

* ``SCA_VERDICT_CUTOVER_ENABLED``: on when unset (stage 2b-13), off when
  empty or anything but an explicit true token, read at every call;
  docker-compose, Helm, ``.env.example`` and the env reference (EN and KO)
  carry the same default (hardening rule 2: one setting in five places).
  On by default still moves nothing before an operator arms the beat.
* The beat: the cutover every 15 minutes on minutes no other beat uses, on the
  security check queue; the consistency check daily at 03:25 UTC on the
  default queue; the admin guide says the same times (rule 4).
* The cutover task: with the flag off it does not call the cutover and
  reports a skipped run with a reason the task run recorder accepts; with it
  on but not armed (2b-12b) the same with ``not_armed``; with it on and
  armed it runs one pass with its budget, as ``beat``, and a failed pair
  fails the run.
* The consistency task tells every active super admin when a count is not
  zero and nobody when the check is clean; its English text is the catalog's
  and the Korean text needs the same parameters.
* The write ban's error is told apart from any other check violation.
* Migration 0114 attaches the trigger 0110's function names in its error and
  replaces the function with the same comparisons plus the user deletion case.
"""

from __future__ import annotations

import importlib.util
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml
from celery.schedules import crontab

from core.config import sca_verdict_cutover_enabled, sca_verdict_finalize_after_days
from models.sync_state import is_valid_skipped_reason
from services import sca_identity_link
from services.sca_verdict_consistency import ConsistencyReport
from tasks import sca_verdict_consistency as consistency_task
from tasks import sca_verdict_cutover as cutover_task
from tasks.celery_app import _SECURITY_CHECK_QUEUE, _build_beat_schedule, celery_app

REPO = Path(__file__).resolve().parents[4]
BACKEND = REPO / "apps" / "backend"
FLAG = "SCA_VERDICT_CUTOVER_ENABLED"
VERSIONS = BACKEND / "alembic" / "versions"
LOCALES = REPO / "apps" / "frontend" / "src" / "locales"
GUIDE_EN = REPO / "docs-site" / "docs" / "admin-guide" / "security-check-uploads.md"
KO_ROOT = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
GUIDE_KO = KO_ROOT / "admin-guide" / "security-check-uploads.md"
PLACEHOLDER = re.compile(r"{{(\w+)}}")


# ---------------------------------------------------------------------------
# The flag
# ---------------------------------------------------------------------------


def test_on_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(FLAG, raising=False)
    assert sca_verdict_cutover_enabled() is True


@pytest.mark.parametrize("raw", ["true", "TRUE", "1", "yes", "on", " true "])
def test_on_for_true_tokens(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv(FLAG, raw)
    assert sca_verdict_cutover_enabled() is True


@pytest.mark.parametrize("raw", ["", "false", "0", "no", "off", "ture", "enabled"])
def test_off_for_anything_else(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv(FLAG, raw)
    assert sca_verdict_cutover_enabled() is False


def test_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(FLAG, "true")
    assert sca_verdict_cutover_enabled() is True
    monkeypatch.setenv(FLAG, "false")
    assert sca_verdict_cutover_enabled() is False


_COMPOSE_LINE = re.compile(
    rf"^\s+{FLAG}: \$\{{{FLAG}(?P<op>:?-)(?P<default>[^}}]*)\}}$",
    re.M,
)


def _compose_entry() -> tuple[str, str]:
    compose = (REPO / "docker-compose.yml").read_text()
    [match] = list(_COMPOSE_LINE.finditer(compose))
    return match.group("op"), match.group("default")


@pytest.mark.parametrize(
    ("env", "enabled"),
    [({}, True), ({FLAG: ""}, False), ({FLAG: "false"}, False), ({FLAG: "true"}, True)],
)
def test_compose_renders_unset_as_on_and_empty_as_off(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], enabled: bool
) -> None:
    """``${VAR-true}``: unset takes the default and reads as on, an empty
    value reaches the backend as empty and reads as off, so an operator's
    ``SCA_VERDICT_CUTOVER_ENABLED=`` opts out (compose interpolation spec)."""
    op, default = _compose_entry()
    assert (op, default) == ("-", "true")
    if FLAG not in env:
        rendered = default
    elif op == ":-" and env[FLAG] == "":
        rendered = default
    else:
        rendered = env[FLAG]
    monkeypatch.setenv(FLAG, rendered)
    assert sca_verdict_cutover_enabled() is enabled


def test_the_compose_line_is_in_the_backend_environment_every_worker_shares() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    shared = compose["x-backend-env"]
    assert shared[FLAG] == "${SCA_VERDICT_CUTOVER_ENABLED-true}"


def test_helm_passes_the_flag_on_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["scaVerdictCutover"] is True
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert f"{FLAG}: {{{{ .Values.env.scaVerdictCutover | quote }}}}" in configmap
    readme = (chart / "README.md").read_text()
    assert "| `env.scaVerdictCutover` | `true` |" in readme
    for helm_guide in (
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO_ROOT / "installation" / "helm.md",
    ):
        assert "| `env.scaVerdictCutover` | `true` |" in helm_guide.read_text(), helm_guide


def test_env_example_and_reference_say_on() -> None:
    assert f"# {FLAG}=true\n" in (REPO / ".env.example").read_text()
    reference = Path("reference") / "env-variables.md"
    for root in (REPO / "docs-site" / "docs", KO_ROOT):
        text = (root / reference).read_text()
        assert f"| `{FLAG}` | `true` | `config.py` |" in text, root


# ---------------------------------------------------------------------------
# The beat
# ---------------------------------------------------------------------------


def _entry_of(task: str) -> dict[str, Any]:
    [entry] = [e for e in _build_beat_schedule().values() if e["task"] == task]
    return entry


def test_the_cutover_runs_every_quarter_hour_on_minutes_no_other_beat_uses() -> None:
    entry = _entry_of(cutover_task.TASK_NAME)
    schedule = entry["schedule"]
    assert isinstance(schedule, crontab)
    assert schedule.minute == {7, 22, 37, 52}
    assert schedule.hour == set(range(24))
    assert entry["options"]["expires"] == 15 * 60
    others = [
        e["schedule"].minute
        for e in _build_beat_schedule().values()
        if e["task"] != cutover_task.TASK_NAME and isinstance(e["schedule"], crontab)
    ]
    assert others and all(not (minutes & schedule.minute) for minutes in others)


def test_the_consistency_check_runs_daily_at_0325() -> None:
    entry = _entry_of(consistency_task.TASK_NAME)
    schedule = entry["schedule"]
    assert isinstance(schedule, crontab)
    assert (schedule.hour, schedule.minute) == ({3}, {25})
    assert schedule.day_of_week == set(range(7))
    taken = [
        (e["schedule"].hour, e["schedule"].minute)
        for e in _build_beat_schedule().values()
        if e["task"] != consistency_task.TASK_NAME and isinstance(e["schedule"], crontab)
    ]
    assert not any(3 in hours and 25 in minutes for hours, minutes in taken)


def test_the_cutover_runs_on_the_security_check_queue_and_the_check_on_the_default() -> None:
    routes = celery_app.conf.task_routes
    assert routes[cutover_task.TASK_NAME] == {"queue": _SECURITY_CHECK_QUEUE}
    assert consistency_task.TASK_NAME not in routes
    assert cutover_task.TASK_NAME in celery_app.tasks
    assert consistency_task.TASK_NAME in celery_app.tasks


@pytest.mark.parametrize("guide", [GUIDE_EN, GUIDE_KO])
def test_the_admin_guide_says_what_the_beat_does(guide: Path) -> None:
    """Rule 4: the guide promises the times, the flag and its default."""
    text = guide.read_text()
    section = text.split("{#sca-verdict-cutover}", 1)[1].split("\n## ", 1)[0]
    words = " ".join(section.split())
    minutes = sorted(_entry_of(cutover_task.TASK_NAME)["schedule"].minute)
    if guide == GUIDE_EN:
        assert ":07, :22, :37 and :52" in section
        assert (
            "It is on by default from 0.30.0, but moves nothing until an operator arms it"
        ) in words
    else:
        assert "7분, 22분, 37분, 52분" in section
        assert "0.30.0부터 기본값은 켜짐이지만, 운영자가 미리 보기로 beat를 켜기" in words
    assert minutes == [7, 22, 37, 52]
    assert "03:25 UTC" in section
    from services.sca_verdict_cutover import PAIR_SECONDS
    from services.sca_verdict_cutover_budget import STREAK_LIMIT

    assert (PAIR_SECONDS, STREAK_LIMIT) == (60.0, 4)
    if guide == GUIDE_EN:
        assert "60 seconds" in section and "four runs in a row" in section
    else:
        assert "60초" in section and "네 번 연속" in section
    assert "--pair-seconds 0" in section and "time_budget_pairs" in section
    assert FLAG in section and "env.scaVerdictCutover" in section
    assert 'outcome="skipped"' in section


# ---------------------------------------------------------------------------
# The cutover task
# ---------------------------------------------------------------------------


class _Summary:
    def __init__(self, failed: int = 0) -> None:
        self.pairs_failed = failed
        self.pairs: list[Any] = []

    def as_dict(self) -> dict[str, Any]:
        return {"pairs_cut_over": 1, "pairs_failed": self.pairs_failed}


@pytest.fixture(autouse=True)
def _no_streaks(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The streak store, kept here instead of Redis."""
    seen: list[Any] = []

    def record(pairs: Any) -> dict[Any, int]:
        seen.append(pairs)
        return {}

    monkeypatch.setattr(cutover_task, "record_pass", record)
    return seen


@dataclass
class _Arming:
    """The arming marker, kept here instead of the database."""

    armed: bool = True
    reads: int = 0

    def __call__(self) -> bool:
        self.reads += 1
        return self.armed


@pytest.fixture(autouse=True)
def no_finalize_pass(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The finalize half of a run (stage 2b-16b) reads the database; its
    own tests are below and in the integration suite."""
    budgets: list[float] = []

    def fake(budget_seconds: float) -> dict[str, Any]:
        budgets.append(budget_seconds)
        return {}

    monkeypatch.setattr(cutover_task, "_finalize_pass", fake)
    return budgets


@pytest.fixture(autouse=True)
def arming(monkeypatch: pytest.MonkeyPatch) -> _Arming:
    marker = _Arming()
    monkeypatch.setattr(cutover_task, "_armed", marker)
    return marker


def test_flag_off_skips_without_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: calls.append(kw))
    monkeypatch.setenv(FLAG, "false")
    result = cutover_task.sca_verdict_cutover_task.run()
    assert result == {"skipped_reason": "disabled"}
    assert calls == []
    assert is_valid_skipped_reason(result["skipped_reason"])


def test_flag_off_skips_before_reading_the_arming_marker(
    monkeypatch: pytest.MonkeyPatch, arming: _Arming
) -> None:
    monkeypatch.setenv(FLAG, "false")
    cutover_task.sca_verdict_cutover_task.run()
    assert arming.reads == 0


def test_the_default_runs_the_beat_but_waits_for_the_arming_marker(
    monkeypatch: pytest.MonkeyPatch, arming: _Arming
) -> None:
    """Stage 2b-13: an installation that never set the flag gets the beat,
    and the beat still moves nothing until an operator's preview armed it."""
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: calls.append(kw))
    monkeypatch.delenv(FLAG, raising=False)
    arming.armed = False
    assert cutover_task.sca_verdict_cutover_task.run() == {"skipped_reason": "not_armed"}
    assert calls == [] and arming.reads == 1


def test_flag_on_but_not_armed_skips_without_a_pass(
    monkeypatch: pytest.MonkeyPatch, arming: _Arming
) -> None:
    """Stage 2b-12b: the beat moves nothing until an operator's full preview
    armed it; the run is recorded as skipped with a reason the task run
    recorder accepts."""
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: calls.append(kw))
    monkeypatch.setenv(FLAG, "true")
    arming.armed = False
    result = cutover_task.sca_verdict_cutover_task.run()
    assert result == {"skipped_reason": "not_armed"}
    assert calls == []
    assert arming.reads == 1
    assert is_valid_skipped_reason(result["skipped_reason"])
    assert not is_valid_skipped_reason(result["skipped_reason"], sync_only=True)


def test_flag_on_runs_one_bounded_pass_as_the_beat(monkeypatch: pytest.MonkeyPatch) -> None:
    from celery.exceptions import SoftTimeLimitExceeded

    calls: list[dict[str, Any]] = []

    def fake(**kwargs: Any) -> _Summary:
        calls.append(kwargs)
        return _Summary()

    monkeypatch.setattr(cutover_task, "run_cutover", fake)
    monkeypatch.setenv(FLAG, "true")
    result = cutover_task.sca_verdict_cutover_task.run()
    assert result == {"pairs_cut_over": 1, "pairs_failed": 0, "pairs_time_budget_repeated": 0}
    assert calls == [
        {
            "budget_seconds": cutover_task.BUDGET_SECONDS,
            "reraise": (SoftTimeLimitExceeded,),
            "invoked_by": "beat",
        }
    ]


def test_a_failed_pair_fails_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: _Summary(failed=2))
    monkeypatch.setenv(FLAG, "true")
    with pytest.raises(RuntimeError, match="failed for 2 pairs"):
        cutover_task.sca_verdict_cutover_task.run()


def test_a_pair_at_the_streak_limit_fails_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    from services.sca_verdict_cutover_budget import STREAK_LIMIT

    pair = (uuid.uuid4(), "sca")
    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: _Summary())
    monkeypatch.setenv(FLAG, "true")
    monkeypatch.setattr(cutover_task, "record_pass", lambda pairs: {pair: STREAK_LIMIT - 1})
    assert cutover_task.sca_verdict_cutover_task.run()["pairs_time_budget_repeated"] == 0
    monkeypatch.setattr(cutover_task, "record_pass", lambda pairs: {pair: STREAK_LIMIT})
    with pytest.raises(RuntimeError, match="1 pairs ran out .* 4 or more passes"):
        cutover_task.sca_verdict_cutover_task.run()


def test_an_unreadable_streak_store_does_not_fail_the_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def down(pairs: Any) -> dict[Any, int]:
        raise ConnectionError("redis down")

    monkeypatch.setattr(cutover_task, "run_cutover", lambda **kw: _Summary())
    monkeypatch.setattr(cutover_task, "record_pass", down)
    monkeypatch.setenv(FLAG, "true")
    assert cutover_task.sca_verdict_cutover_task.run()["pairs_time_budget_repeated"] == 0


def test_the_summary_always_counts_time_budget_skips() -> None:
    from services.sca_verdict_cutover import CutoverSummary, PairCutover

    summary = CutoverSummary()
    assert summary.as_dict()["pairs_time_budget"] == 0
    pid = uuid.uuid4()
    summary.add(PairCutover(pid, "sca", outcome="skipped", reason="time_budget"))
    summary.add(PairCutover(pid, "container", outcome="skipped", reason="no_baseline_scan"))
    assert summary.as_dict()["pairs_time_budget"] == 1


def test_the_pass_budget_leaves_room_for_the_last_pair_within_the_quarter_hour() -> None:
    from services.sca_verdict_cutover import PAIR_SECONDS

    assert cutover_task.BUDGET_SECONDS + PAIR_SECONDS < 15 * 60


# ---------------------------------------------------------------------------
# The consistency task and its notification
# ---------------------------------------------------------------------------


class _FakeSession:
    def rollback(self) -> None:
        pass


def _run_check(
    monkeypatch: pytest.MonkeyPatch,
    report: ConsistencyReport,
    admins: list[uuid.UUID],
    *,
    refuse: bool = False,
) -> tuple[dict[str, Any], list[tuple[tuple[Any, ...], dict[str, Any]]], list[Any]]:
    from contextlib import contextmanager

    sent: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    stored: list[Any] = []

    @contextmanager
    def scope() -> Any:
        yield _FakeSession()

    monkeypatch.setattr(consistency_task, "sync_session_scope", scope)
    monkeypatch.setattr(consistency_task, "check_consistency", lambda session: report)
    monkeypatch.setattr(consistency_task, "_active_super_admin_ids", lambda session: admins)
    monkeypatch.setattr(consistency_task, "store_report", stored.append)
    import tasks.notify as notify

    def delay(*args: Any, **kwargs: Any) -> None:
        if refuse:
            raise ConnectionError("broker down")
        sent.append((args, kwargs))

    monkeypatch.setattr(notify.send_notification_task, "delay", delay)
    summary = consistency_task.sca_verdict_consistency_task.run()
    return summary, sent, stored


def test_a_clean_check_tells_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    summary, sent, stored = _run_check(monkeypatch, report, [uuid.uuid4()])
    assert sent == [] and summary["notifications_queued"] == 0
    assert stored == [report]


def test_a_defect_tells_every_super_admin_once(monkeypatch: pytest.MonkeyPatch) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    report.add("unlinked_rows", [(uuid.uuid4(), "sca", 3)])
    report.add("untargeted_rows", [(uuid.uuid4(), "container", 2)])
    admins = [uuid.uuid4(), uuid.uuid4()]
    summary, sent, stored = _run_check(monkeypatch, report, admins)
    assert summary["notifications_queued"] == 2
    assert stored == [report]
    assert [kwargs["user_id"] for _, kwargs in sent] == [str(a) for a in admins]
    for args, kwargs in sent:
        assert args[0] == "security_check" and args[2] == [] and args[3] == []
        # The ticket webhook guide tells adapters to deduplicate on it.
        assert args[1]["checked_at"] == report.checked_at.isoformat()
        assert kwargs["in_app_message_key"] == "sca_verdict_consistency_defects"
        assert kwargs["in_app_params"] == {"defect_count": 5, "pair_count": 2}
        assert kwargs["in_app_link"] == "/admin/health"
        assert "5 defects in 2 projects" in kwargs["in_app_body"]


def test_a_broker_failure_costs_the_notification_not_the_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    report.add("unlinked_rows", [(uuid.uuid4(), "sca", 1)])
    summary, sent, stored = _run_check(monkeypatch, report, [uuid.uuid4()], refuse=True)
    assert sent == [] and summary["notifications_queued"] == 0
    assert stored == [report] and summary["defects_unlinked_rows"] == 1


def _catalog(lang: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (LOCALES / lang / "notifications.json").read_text(encoding="utf-8")
    )
    return data["message"][consistency_task.MESSAGE_KEY]  # type: ignore[no-any-return]


def test_the_notification_text_is_the_catalogs_with_the_same_parameters() -> None:
    title, body = consistency_task.message_text(5, 2)
    values = {"defect_count": "5", "pair_count": "2"}
    en = _catalog("en")
    for lang in ("en", "ko"):
        text = _catalog(lang)
        used = set(PLACEHOLDER.findall(text["title"])) | set(PLACEHOLDER.findall(text["body"]))
        assert used == set(values), lang
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["title"]) == title
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["body"]) == body


def test_the_notification_kind_is_one_the_enum_holds() -> None:
    from models.notification import NOTIFICATION_KIND_VALUES

    assert consistency_task.NOTIFICATION_KIND in NOTIFICATION_KIND_VALUES


# ---------------------------------------------------------------------------
# The write ban's error
# ---------------------------------------------------------------------------


def _error(code: str | None, constraint: str | None, *, asyncpg: bool = False) -> Exception:
    exc = Exception("db")
    if asyncpg:
        orig: Any = SimpleNamespace(sqlstate=code, constraint_name=constraint)
    else:
        orig = SimpleNamespace(pgcode=code, diag=SimpleNamespace(constraint_name=constraint))
    exc.orig = orig  # type: ignore[attr-defined]
    return exc


@pytest.mark.parametrize("asyncpg", [False, True])
def test_the_write_ban_is_told_apart(asyncpg: bool) -> None:
    ban = sca_identity_link.CUTOVER_WRITE_BAN
    assert sca_identity_link.is_cutover_write_refused(_error("23514", ban, asyncpg=asyncpg))
    other = "ck_vulnerability_findings_status"
    assert not sca_identity_link.is_cutover_write_refused(_error("23514", other, asyncpg=asyncpg))
    assert not sca_identity_link.is_cutover_write_refused(_error("55P03", ban, asyncpg=asyncpg))
    assert not sca_identity_link.is_cutover_write_refused(Exception("no orig"))


# ---------------------------------------------------------------------------
# Migration 0114
# ---------------------------------------------------------------------------


def _load(name: str) -> ModuleType:
    [path] = list(VERSIONS.glob(f"{name}_*.py"))
    spec = importlib.util.spec_from_file_location(f"_migration_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def m0110() -> ModuleType:
    return _load("0110")


@pytest.fixture(scope="module")
def m0114() -> ModuleType:
    return _load("0114")


def test_0114_follows_0113_and_names_the_trigger_the_function_raises(
    m0110: ModuleType, m0114: ModuleType
) -> None:
    assert (m0114.revision, m0114.down_revision) == ("0114", "0113")
    assert m0114.TRIGGER_NAME == sca_identity_link.CUTOVER_WRITE_BAN
    assert f"CONSTRAINT = '{m0114.TRIGGER_NAME}'" in m0114._CUTOVER_WRITE_BAN_FUNCTION
    assert f"CONSTRAINT = '{m0114.TRIGGER_NAME}'" in m0110._CUTOVER_WRITE_BAN_FUNCTION
    trigger = m0114._CUTOVER_WRITE_BAN_TRIGGER
    assert trigger.startswith(f"CREATE TRIGGER {m0114.TRIGGER_NAME} ")
    assert "BEFORE INSERT OR UPDATE ON vulnerability_findings FOR EACH ROW" in trigger
    assert f"EXECUTE FUNCTION {m0114.FUNCTION_NAME}()" in trigger
    assert m0114.FUNCTION_NAME in m0110._CUTOVER_WRITE_BAN_FUNCTION


def test_0114_compares_the_columns_0110_compares(m0110: ModuleType, m0114: ModuleType) -> None:
    """The same columns unchanged (the users apart), the same insert branch,
    the same refusal; new are the user deletion case and the old scan's pair
    on an update."""
    old, new = m0110._CUTOVER_WRITE_BAN_FUNCTION, m0114._CUTOVER_WRITE_BAN_FUNCTION
    compared = re.compile(r"NEW\.(\w+) IS NOT DISTINCT FROM OLD\.(\w+)")
    assert {a for a, _ in compared.findall(new)} == {a for a, _ in compared.findall(old)}
    assert set(m0114._UNCHANGED_EXCEPT_USERS) | set(m0114._USER_COLUMNS) == {
        *m0110._MOVED_SNAPSHOT_COLUMNS,
        "scan_id",
    }

    def insert_branch(body: str) -> str:
        return body.split("ELSIF", 1)[1].split("END IF;", 1)[0]

    def refusal(body: str) -> str:
        return body.split("RAISE EXCEPTION", 1)[1]

    assert insert_branch(new) == insert_branch(old)
    assert refusal(new) == refusal(old)
    assert "WHERE s.id = NEW.scan_id\n" in old
    assert "WHERE s.id IN (NEW.scan_id, old_scan)\n" in new
    assert "old_scan := OLD.scan_id;" in new.split("IF TG_OP = 'UPDATE' THEN", 1)[1][:40]
    users_case = new.split("ON DELETE SET NULL", 1)[1].split("END IF;", 1)[0]
    for column in m0114._USER_COLUMNS:
        assert f"NEW.{column} IS NULL" in users_case
        assert f"u.id = OLD.{column}" in users_case


def test_0114_attaches_in_its_transaction_with_a_lock_timeout(m0114: ModuleType) -> None:
    executed: list[str] = []
    m0114.op = SimpleNamespace(execute=executed.append)  # type: ignore[attr-defined]
    m0114.upgrade()
    assert executed[0] == "SET LOCAL lock_timeout = '10s'"
    assert executed[1] == m0114._CUTOVER_WRITE_BAN_FUNCTION
    assert executed[2] == m0114._CUTOVER_WRITE_BAN_TRIGGER
    assert executed[3] == "RESET lock_timeout"
    source = (VERSIONS / "0114_sca_verdict_cutover_write_ban.py").read_text()
    assert "CONCURRENTLY" not in source.split('"""', 2)[2]
    assert "autocommit_block" not in source
    with pytest.raises(NotImplementedError):
        m0114.downgrade()


# ---------------------------------------------------------------------------
# The script's time budget
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "expected"),
    [([], 60.0), (["--pair-seconds", "0"], float("inf")), (["--pair-seconds", "300"], 300.0)],
)
def test_the_script_takes_a_pair_budget(
    monkeypatch: pytest.MonkeyPatch, argv: list[str], expected: float
) -> None:
    from scripts import sca_verdict_cutover as script
    from services.sca_verdict_cutover import CutoverSummary

    calls: list[dict[str, Any]] = []

    def run(**kwargs: Any) -> CutoverSummary:
        calls.append(kwargs)
        return CutoverSummary()

    monkeypatch.setattr(script, "run_cutover", run)
    monkeypatch.setattr(script, "_print_left", lambda project_ids: 0)
    assert script.main(["--project", str(uuid.uuid4()), *argv]) == 0
    assert calls[0]["pair_seconds"] == expected


def test_the_script_refuses_a_negative_budget() -> None:
    from scripts import sca_verdict_cutover as script

    with pytest.raises(SystemExit) as exit_info:
        script.main(["--pair-seconds", "-1"])
    assert exit_info.value.code == 2


FINALIZE = "SCA_VERDICT_FINALIZE_AFTER_DAYS"


def test_the_finalize_wait_reaches_every_workload_with_the_code_default() -> None:
    """Compose, the env example, Helm values, the configmap and both Helm
    guides carry the same default as ``sca_verdict_finalize_after_days``
    (stage 2b-16b), so an operator can change it on either install."""
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.delenv(FINALIZE, raising=False)
    try:
        default = sca_verdict_finalize_after_days()
    finally:
        monkeypatch.undo()
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert compose["x-backend-env"][FINALIZE] == f"${{{FINALIZE}:-{default}}}"
    assert f"# {FINALIZE}={default}\n" in (REPO / ".env.example").read_text()
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["scaVerdictFinalizeAfterDays"] == default
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert f"{FINALIZE}: {{{{ .Values.env.scaVerdictFinalizeAfterDays | quote }}}}" in configmap
    row = f"| `env.scaVerdictFinalizeAfterDays` | `{default}` |"
    for page in (
        chart / "README.md",
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO_ROOT / "installation" / "helm.md",
    ):
        assert row in page.read_text(), page
