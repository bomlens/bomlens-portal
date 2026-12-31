# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the diagnostics file may hold.

The file is made to be handed to somebody outside the company, so these models
decide what leaves, and not the code that fills them. A value is one of a
closed list, a number within bounds, a time or a yes/no. The strings that
are none of these (:data:`Release`, :data:`Commit`, :data:`Revision`) have a
form of their own, and anything else is written as ``other``. No model takes a
key it does not name.

``tests/unit/test_diagnostics_schema.py`` walks the JSON schema of the whole
file and fails on any other kind of field, and the finished bytes are read back
through :class:`Diagnostics` before they are sent
(``services.diagnostics_service.serialize``).

These models are not the ones of the health or the task screen: a field added
there must not arrive here by itself.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated, Final, Generic, Literal, Self, TypeVar

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from models.scan import SCAN_KIND_VALUES, SCAN_STATUS_VALUES
from models.sync_state import SKIPPED_REASON_VALUES
from schemas.admin_ops import HealthStatus, TrivyDbFreshness
from schemas.admin_tasks import LateCause, RunOutcome, TaskState
from services import diagnostics_settings as settings
from services.scan_outcome import (
    DEGRADABLE_STAGES,
    LICENSE_LOOKUP_REASONS,
    SCANCODE_SKIP_REASONS,
    STAGE_REASONS,
)

OTHER: Final = "other"
UNKNOWN: Final = "unknown"
UNEXPECTED: Final = "unexpected"

# ---------------------------------------------------------------------------
# Closed lists. ``tests/contracts/`` holds the same ones for the screens, and
# is not in the runtime image, so they are written here and compared in tests.
# ---------------------------------------------------------------------------

#: What a reader is told when a part could not be read.
FAILURES: Final = ("timeout", "busy", "error")
#: PostgreSQL and Redis also say how they refused.
HEALTH_FAILURES: Final = (*FAILURES, "auth_failed", "refused", "unresolved")

SECTIONS: Final = (
    "versions",
    "health",
    "vulnerability_database",
    "scheduled_tasks",
    "queues",
    "workers",
    "disk",
    "scans",
    "finished_scans",
    "scan_stages",
    "settings",
    "scale",
)

HEALTH_COMPONENTS: Final = (
    "postgres",
    "redis",
    "celery",
    "beat",
    "disk",
    "active_scans",
    "last_24h_errors",
    "vulnerability_rematch",
    "backup",
    "migrations",
    "queues",
    "engine",
    "audit_export",
    "gate_verdict_repost",
    "worker_build",
)

HEALTH_DETAIL_CODES: Final = (
    "active_scans.count",
    "audit_export.behind_capped",
    "audit_export.never_delivered",
    "audit_export.not_delivering",
    "audit_export.ok",
    "audit_export.stuck",
    "audit_export.waiting_first_run",
    "backup.after_restore",
    "backup.failed",
    "backup.failed_none_completed",
    "backup.none_recorded",
    "backup.not_due_yet",
    "backup.ok",
    "backup.overdue",
    "backup.unreadable",
    "beat.never_published",
    "beat.no_record",
    "beat.ok",
    "beat.starting",
    "beat.stopped",
    "beat.unreadable",
    "celery.no_reply",
    "celery.queues_unconsumed",
    "celery.stopped_idle",
    "celery.stopped_waiting",
    "celery.workers_responded",
    "disk.worst_mount",
    "disk.worst_mount_unknown",
    "engine.backlog",
    "engine.not_picked_up",
    "engine.not_reading",
    "engine.unreadable",
    "engine.waiting",
    "gate_verdict_repost.last_run",
    "gate_verdict_repost.never",
    "gate_verdict_repost.stale",
    "last_24h_errors.count",
    "migrations.ahead",
    "migrations.at_head",
    "migrations.behind",
    "migrations.unknown",
    "probe.unreadable",
    "queues.backlog",
    "queues.unreadable",
    "queues.waiting",
    "redis.ping_false",
    "vulnerability_rematch.failing",
    "vulnerability_rematch.failing_and_no_sbom",
    "vulnerability_rematch.no_sbom",
    "vulnerability_rematch.overdue",
    "vulnerability_rematch.overdue_and_failing",
    "vulnerability_rematch.overdue_and_failing_and_no_sbom",
    "vulnerability_rematch.overdue_and_no_sbom",
    "vulnerability_rematch.up_to_date",
    "vulnerability_rematch.up_to_date_and_no_sbom",
    "vulnerability_rematch.upload_lost",
    "worker_build.answering",
    "worker_build.missing",
    "worker_build.missing_scans",
    "worker_build.no_report",
)

SCHEDULE_NAMES: Final = (
    "anonymisation-expiry-sweep-daily",
    "audit-export-every-five-minutes",
    "audit-log-retention-report-daily",
    "auth-token-retention-daily",
    "bomlens-engine-reaper-five-minutely",
    "change-request-expiry-hourly",
    "commit-status-guard-five-minutely",
    "daily-auto-backup",
    "deployment-record-retention-daily",
    "eol-catalog-refresh-weekly",
    "epss-catalog-refresh-daily",
    "finding-episode-retention-daily",
    "finding-episode-seed-hourly",
    "finding-priority-backfill-daily",
    "finding-priority-catch-up-five-minutely",
    "gate-verdict-repost-five-minutely",
    "gate-verdict-retention-daily",
    "kev-catalog-refresh-daily",
    "malicious-catalog-refresh-weekly",
    "operational-retention-daily",
    "operator-alert-check-five-minutely",
    "posture-snapshot-hourly",
    "posture-snapshot-retention-daily",
    "queue-backlog-alert-every-five-minutes",
    "sca-identity-backfill-quarter-hourly",
    "sca-verdict-consistency-daily",
    "scan-retention-six-hourly",
    "scan-schedule-poll-15-minutes",
    "scan-source-cleaner-six-hourly",
    "security-check-alerts-daily",
    "security-check-reclaim-ten-minutely",
    "security-check-retention-six-hourly",
    "security-check-unit-retire-sweep-daily",
    "security-finding-exception-expiry-daily",
    "security-finding-initial-calc-quarter-hourly",
    "security-finding-sla-refresh-hourly",
    "security-finding-sla-sweep-daily",
    "source-archive-cleaner-six-hourly",
    "source-match-preview-sweep-ten-minutely",
    "stale-scan-reaper-half-hourly",
    "toolchain-cache-cleaner-default-six-hourly",
    "toolchain-cache-cleaner-scan-six-hourly",
    "trivy-db-refresh-weekly",
    "vuln-sla-sweep-daily",
    "vulnerability-rematch-six-hourly",
    "workspace-cleaner-half-hourly",
)

#: Every ``detail_code`` a task run records.
TASK_DETAIL_CODES: Final = (
    "security_finding_sla_sweep.complete",
    "task_run.cancelled",
    "task_run.expired",
    "task_run.redelivered",
    "vuln_sla_sweep.complete",
)

QUEUE_NAMES: Final = (
    "trustedoss.scan",
    "trustedoss.default",
    "trustedoss.security_check",
    "trustedoss.engine",
)

VOLUME_NAMES: Final = ("workspace", "trivy_db", "root_fs", "postgres", "redis")

FINISHED_STATUSES: Final = tuple(
    status for status in SCAN_STATUS_VALUES if status not in ("queued", "running")
)

#: Orders of magnitude. ``unknown`` is a table PostgreSQL has no estimate for.
SCALE_BUCKETS: Final = (
    "0",
    "1-9",
    "10-99",
    "100-999",
    "1000-9999",
    "10000-99999",
    "100000-999999",
    "1000000-9999999",
    "10000000+",
    UNKNOWN,
)

#: An allowance, not a guess: no released version, commit or revision has
#: another form, and a value that has another is written as ``other``.
RELEASE_PATTERN: Final = (
    r"^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-rc\.[0-9]{1,2})?|unknown|other)$"
)
COMMIT_PATTERN: Final = r"^([0-9a-f]{7}|[0-9a-f]{40}|unknown|other)$"
REVISION_PATTERN: Final = r"^([0-9]{4}|other)$"

if TYPE_CHECKING:
    Failure = str
    HealthFailure = str
    SectionName = str
    ComponentName = str
    HealthDetailCode = str
    ScheduleName = str
    TaskDetailCode = str
    SkippedReason = str
    QueueName = str
    VolumeName = str
    ScanKind = str
    FinishedStatus = str
    Stage = str
    StageReason = str
    ScancodeReason = str
    LookupReason = str
    Bucket = str
    ChoiceName = str
    ChoiceValue = str
    NumberName = str
    SwitchName = str
    RateName = str
    RatePeriod = str
    PresenceName = str
else:
    Failure = Literal[FAILURES]
    HealthFailure = Literal[HEALTH_FAILURES]
    SectionName = Literal[SECTIONS]
    ComponentName = Literal[HEALTH_COMPONENTS]
    HealthDetailCode = Literal[(*HEALTH_DETAIL_CODES, OTHER)]
    ScheduleName = Literal[SCHEDULE_NAMES]
    TaskDetailCode = Literal[(*TASK_DETAIL_CODES, OTHER)]
    SkippedReason = Literal[(*SKIPPED_REASON_VALUES, UNEXPECTED, OTHER)]
    QueueName = Literal[QUEUE_NAMES]
    VolumeName = Literal[VOLUME_NAMES]
    ScanKind = Literal[SCAN_KIND_VALUES]
    FinishedStatus = Literal[FINISHED_STATUSES]
    Stage = Literal[(*DEGRADABLE_STAGES, UNKNOWN)]
    StageReason = Literal[(*STAGE_REASONS, UNKNOWN)]
    ScancodeReason = Literal[(*SCANCODE_SKIP_REASONS, UNKNOWN)]
    LookupReason = Literal[(*LICENSE_LOOKUP_REASONS, UNKNOWN)]
    Bucket = Literal[SCALE_BUCKETS]
    ChoiceName = Literal[tuple(settings.CHOICES)]
    ChoiceValue = Literal[
        tuple(sorted({value for spec in settings.CHOICES.values() for value in spec.values}))
    ]
    NumberName = Literal[tuple(settings.NUMBERS)]
    SwitchName = Literal[tuple(settings.SWITCHES)]
    RateName = Literal[tuple(settings.RATES)]
    RatePeriod = Literal[settings.RATE_PERIODS]
    PresenceName = Literal[settings.PRESENCE]

Release = Annotated[str, Field(pattern=RELEASE_PATTERN)]
Commit = Annotated[str, Field(pattern=COMMIT_PATTERN)]
Revision = Annotated[str, Field(pattern=REVISION_PATTERN)]

#: The most any count, size or number of seconds may be.
COUNT_MAX: Final = 10**12
BYTES_MAX: Final = 10**18
Count = Annotated[int, Field(ge=0, le=COUNT_MAX)]
Bytes = Annotated[int, Field(ge=0, le=BYTES_MAX)]
Percent = Annotated[float, Field(ge=0, le=100)]
Seconds = Annotated[float, Field(ge=0, le=COUNT_MAX)]
#: A number of a setting, which its own range bounds further.
Small = Annotated[int, Field(ge=0, le=100_000)]
SmallFraction = Annotated[float, Field(ge=0, le=100_000)]
SettingState = Literal["default", "set", "invalid", "out_of_range", "overridden", "not_shown"]

T = TypeVar("T")


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)


class Read(Closed, Generic[T]):
    """A part that was read, or why it was not. Never a zero in its place."""

    failure: Failure | None = None
    data: T | None = None

    @model_validator(mode="after")
    def _one_of_them(self) -> Self:
        if (self.failure is None) == (self.data is None):
            raise ValueError("a part has data or a failure")
        return self


class DiagnosticsVersionNumbers(Closed):
    major: Annotated[int, Field(ge=0, le=999)]
    minor: Annotated[int, Field(ge=0, le=999)]
    patch: Annotated[int, Field(ge=0, le=999)] | None = None


#: An alias with a name, which the API description shows.
type DiagnosticsMigrations = Annotated[list[Revision], Field(max_length=10)]


class DiagnosticsVersions(Closed):
    product: Release
    commit: Commit
    python: DiagnosticsVersionNumbers
    postgresql: Read[DiagnosticsVersionNumbers]
    redis: Read[DiagnosticsVersionNumbers]
    #: What this release expects, and what the database is at.
    code_migration: Read[DiagnosticsMigrations]
    database_migration: Read[DiagnosticsMigrations]


class DiagnosticsComponent(Closed):
    name: ComponentName
    status: HealthStatus
    detail_code: HealthDetailCode | None
    value: Count | Seconds | None
    #: Why it could not be read or, for PostgreSQL and Redis, how it refused.
    failure: HealthFailure | None


class DiagnosticsVulnerabilityDatabase(Closed):
    updated_at: AwareDatetime | None
    freshness: TrivyDbFreshness
    refresh_interval_hours: Annotated[int, Field(ge=0, le=9000)] | None


class DiagnosticsBeat(Closed):
    state: Literal["ok", "started", "stale", "unknown"]
    last_published_at: AwareDatetime | None
    started_at: AwareDatetime | None
    #: Entries it knows that this server does not schedule. Not named.
    unlisted: Count


class DiagnosticsLastRun(Closed):
    started_at: AwareDatetime
    finished_at: AwareDatetime | None
    outcome: RunOutcome
    duration_seconds: Seconds | None
    skipped_reason: SkippedReason | None
    detail_code: TaskDetailCode | None


class DiagnosticsScheduledTask(Closed):
    name: ScheduleName
    state: TaskState
    late_cause: LateCause | None
    last_run: DiagnosticsLastRun | None


class DiagnosticsScheduledTasks(Closed):
    beat: Read[DiagnosticsBeat]
    tasks: Read[list[DiagnosticsScheduledTask]]


class DiagnosticsQueue(Closed):
    name: QueueName
    length: Count


class DiagnosticsWorkers(Closed):
    #: Workers that answered in time. A busy one may not.
    answered: Count
    #: Queues none of those consumes. The engine's worker never answers.
    queues_without_worker: list[QueueName]


class DiagnosticsVolume(Closed):
    name: VolumeName
    failure: Failure | None
    status: HealthStatus | None
    total_bytes: Bytes | None
    used_bytes: Bytes | None
    used_pct: Percent | None


class DiagnosticsCurrentScans(Closed):
    queued: Count
    running: Count
    longest_queued_seconds: Count | None
    longest_running_seconds: Count | None


class DiagnosticsFinishedScans(Closed):
    kind: ScanKind
    status: FinishedStatus
    last_24_hours: Count
    last_7_days: Count


class DiagnosticsDegradedStage(Closed):
    stage: Stage
    reason: StageReason
    scans: Count


class DiagnosticsScancodeSkipped(Closed):
    reason: ScancodeReason
    scans: Count


class DiagnosticsLicenseLookupsSkipped(Closed):
    reason: LookupReason
    lookups: Count


class DiagnosticsScanStages(Closed):
    """Of the scans that finished in the last 7 days."""

    degraded: Read[list[DiagnosticsDegradedStage]]
    scancode_skipped: Read[list[DiagnosticsScancodeSkipped]]
    license_lookups_skipped: Read[list[DiagnosticsLicenseLookupsSkipped]]


class DiagnosticsChoiceSetting(Closed):
    name: ChoiceName
    state: SettingState
    value: ChoiceValue | None


class DiagnosticsNumberSetting(Closed):
    name: NumberName
    state: SettingState
    value: Small | SmallFraction | None


class DiagnosticsSwitchSetting(Closed):
    name: SwitchName
    state: SettingState
    value: bool


class DiagnosticsRateSetting(Closed):
    name: RateName
    state: SettingState
    requests: Annotated[int, Field(ge=0, le=settings.RATE_HIGH)] | None
    per: RatePeriod | None


class DiagnosticsPresenceSetting(Closed):
    name: PresenceName
    configured: bool


class DiagnosticsSettings(Closed):
    choices: list[DiagnosticsChoiceSetting]
    numbers: list[DiagnosticsNumberSetting]
    switches: list[DiagnosticsSwitchSetting]
    rate_limits: list[DiagnosticsRateSetting]
    addresses_names_and_secrets: list[DiagnosticsPresenceSetting]


class DiagnosticsScale(Closed):
    users: Bucket
    teams: Bucket
    projects: Bucket
    scans: Bucket
    vulnerabilities: Bucket


class Diagnostics(Closed):
    format_version: Literal[1]
    created_at: AwareDatetime
    #: Sections with a part that could not be read.
    incomplete_sections: list[SectionName]
    versions: DiagnosticsVersions
    health: list[DiagnosticsComponent]
    vulnerability_database: Read[DiagnosticsVulnerabilityDatabase]
    scheduled_tasks: DiagnosticsScheduledTasks
    queues: Read[list[DiagnosticsQueue]]
    workers: Read[DiagnosticsWorkers]
    disk: list[DiagnosticsVolume]
    scans: Read[DiagnosticsCurrentScans]
    finished_scans: Read[list[DiagnosticsFinishedScans]]
    scan_stages: DiagnosticsScanStages
    settings: Read[DiagnosticsSettings]
    scale: Read[DiagnosticsScale]
