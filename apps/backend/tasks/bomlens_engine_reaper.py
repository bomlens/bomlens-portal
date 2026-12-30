# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Remove BomLens engine containers their scan no longer needs.

The runner removes every container it starts, in a ``finally``. That does
not run when the task never gets there: Celery's hard time limit and a
``terminate=True`` revoke kill the worker process, and a worker that is
SIGKILLed takes its ``finally`` with it. An engine container left that way
keeps running, holding memory and possibly network access, with nothing
waiting for it (security review on #522, M1).

This task removes an engine container (the ``bomlens-runner`` package's
``app.kubernetes.io/part-of=bomlens-engine`` label) when any of these holds:

* its scan is in this database and not ``running`` (cancelled, failed,
  finished);
* it is past its deadline label (its own time limit plus margin), which also
  covers a scan this database does not know;
* it has no readable scan id or deadline label.

Only containers carrying this installation's ``bomlens_portal.instance``
label (``BOMLENS_PORTAL_INSTANCE_ID``) are listed at all, and the package
refuses to remove one that is not in that scope. Releases before 0.27.0
labelled them ``trusca.instance``; that label is listed too, in its own scope,
for one release, so a container a stopped worker of the previous release left
behind does not outlive the upgrade.

It runs on the engine queue, on the only worker that can reach the Docker
API: every five minutes from beat when the BomLens engine is in use, and right
away when a scan is cancelled. It never touches a container without the
engine label.

It also removes the env files a killed worker left in the temporary folder
(:func:`remove_env_files`), as every worker does when it starts and every
engine scan before its first container.

It also removes the copies of the Maven and Gradle settings files a killed
worker left in a scan's workspace (:func:`reclaim_registry_copies`): only the
engine worker can tell that no container still needs them.

Before the package, the runner started containers labelled
``trusca.role=bomlens-engine``. Those of this installation are removed too
(:func:`remove_legacy_containers`), so an upgrade does not leave one behind.
That path can go once no installation upgrades from such a release.
"""

from __future__ import annotations

import os
import stat
import subprocess  # noqa: S404 - the docker CLI, fixed arguments
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import structlog
from celery.signals import worker_ready
from sqlalchemy import select

from core.config import (
    portal_instance_id,
    scan_engine_backend,
    workspace_orphan_max_age_seconds,
    workspace_root,
)
from core.db import sync_session_scope
from integrations.bomlens import engine, registry_files
from models import Scan
from tasks.celery_app import celery_app
from tasks.workspace_cleaner import _TERMINAL_STATUSES

log = structlog.get_logger("tasks.bomlens_engine_reaper")


def _scan_statuses(scan_hexes: set[str]) -> dict[str, str]:
    """``{scan hex: status}`` for the scans this database knows."""
    ids: list[uuid.UUID] = []
    for value in scan_hexes:
        try:
            ids.append(uuid.UUID(hex=value))
        except ValueError:
            continue
    if not ids:
        return {}
    with sync_session_scope() as session:
        rows = session.execute(select(Scan.id, Scan.status).where(Scan.id.in_(ids))).all()
        return {scan_id.hex: str(status) for scan_id, status in rows}


#: The component of a container that hands a scan's files to the worker, the
#: runner's and the one :func:`reclaim_registry_copies` starts.
_HAND_OVER = "engine-chown"


def _reap_reason(
    container: engine.EngineContainer, statuses: dict[str, str], now: float
) -> str | None:
    """Why ``container`` should go, or ``None`` to keep it.

    A scan this database does not know keeps its container until the deadline:
    the row may be gone, but the container may also belong to a database this
    worker does not see (a restore, a second installation with the same
    instance id), and the deadline bounds it either way.
    """
    if not container.scan_id or container.deadline is None:
        return "unlabelled"
    if container.deadline < now:
        return "past_deadline"
    if container.component == _HAND_OVER:
        # Its scan has ended, or a worker still ends it. Cut short, root's
        # files stay where the worker cannot remove them.
        return None
    status = statuses.get(container.scan_id)
    if status is None:
        return None
    return None if status == "running" else "scan_not_running"


#: The label the runner before the package put on every engine container.
_LEGACY_LABEL = "trusca.role=bomlens-engine"


def remove_legacy_containers() -> int:
    """Remove this installation's containers from the runner before the package.

    They can only be left over from a worker that was stopped by the upgrade,
    whose scans are gone with it, so none is kept. Best-effort: a daemon that
    cannot be asked is logged and the count is 0.
    """
    instance = portal_instance_id()
    listed = ["docker", "ps", "--all", "--quiet", "--no-trunc"]
    # Both labels as that runner wrote them: it predates the 0.27.0 rename.
    for label in (_LEGACY_LABEL, f"{engine.LEGACY_INSTANCE_LABEL}={instance}"):
        listed += ["--filter", f"label={label}"]
    try:
        done = subprocess.run(  # noqa: S603 - fixed arguments, a label from settings
            listed, capture_output=True, text=True, timeout=60, check=False
        )
        if done.returncode != 0:
            return 0
        ids = [line for line in done.stdout.split() if line]
        for cid in ids:
            subprocess.run(  # noqa: S603 - an id the daemon just listed
                ["docker", "rm", "--force", cid],  # noqa: S607
                capture_output=True,
                timeout=60,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        log.warning("bomlens_reaper_legacy_failed", exc_info=True)
        return 0
    if ids:
        log.warning("bomlens_reaper_legacy_removed", count=len(ids))
    return len(ids)


def _reap_listed(client: Any, containers: list[Any], moment: float, label: str) -> int:
    """Remove the listed containers no running scan needs; the count removed."""
    statuses = _scan_statuses({c.scan_id for c in containers if c.scan_id})
    removed = 0
    for container in containers:
        reason = _reap_reason(container, statuses, moment)
        if reason is None:
            continue
        try:
            # The backend refuses a name outside this installation's scope.
            gone = client.remove_engine_container(container.name)
        except Exception:  # noqa: BLE001 - the others are still to be removed
            log.warning(
                "bomlens_reaper_remove_failed",
                container=container.name,
                scan_id=container.scan_id,
                reason=reason,
                exc_info=True,
            )
            continue
        if gone:
            removed += 1
            log.warning(
                "bomlens_reaper_removed",
                container=container.name,
                scan_id=container.scan_id,
                reason=reason,
                label=label,
            )
    return removed


def reap_engine_containers(
    backend: Any | None = None,
    *,
    legacy_backend: Any | None = None,
    now: float | None = None,
) -> dict[str, int]:
    """Remove the engine containers no running scan needs; return the counts.

    Two scopes: this release's instance label, then the label of the release
    before 0.27.0 (:data:`engine.LEGACY_INSTANCE_LABEL`). On Docker the
    backend's own options carry the label it may see, so each scope needs its
    own backend; with neither argument both are built from the settings.
    Passing only ``backend`` reaps its scope alone. A scope whose listing
    fails is logged and skipped; it does not stop the other.
    """
    moment = time.time() if now is None else now
    scopes: list[tuple[str, Any | None]] = [(engine.INSTANCE_LABEL, backend)]
    if backend is None or legacy_backend is not None:
        scopes.append((engine.LEGACY_INSTANCE_LABEL, legacy_backend))
    handled: set[str] = set()
    seen = removed = 0
    for label, given in scopes:
        try:
            client = given or engine.engine_backend(label)
            listed = client.list_engine_containers(engine.instance_labels(label))
        except Exception:  # noqa: BLE001 - a daemon that cannot be asked is not a crash
            log.warning("bomlens_reaper_list_failed", label=label, exc_info=True)
            continue
        # A container carrying both labels is handled once.
        containers = [c for c in listed if c.name not in handled]
        handled.update(c.name for c in containers)
        seen += len(containers)
        removed += _reap_listed(client, containers, moment, label)
    log.info("bomlens_reaper_done", seen=seen, removed=removed)
    return {"seen": seen, "removed": removed}


#: How long a scan must have ended before its registry copies count as left
#: behind. A cancelled scan's worker still runs: it stops stage 1 and starts
#: the restore run, which mounts the copies, and between the two no container
#: of the scan is listed.
_COPIES_GRACE = timedelta(minutes=10)

#: The longest time between two containers started for the same scan's copies.
_MAX_WAIT_SECONDS = 24 * 3600


def _scan_dirs_with_copies(root: Path) -> dict[str, Path]:
    """``{scan hex: folder}`` for the workspaces that hold registry copies."""
    found: dict[str, Path] = {}
    try:
        children = list(root.iterdir())
    except OSError:
        return {}
    for child in children:
        try:
            scan_hex = uuid.UUID(child.name).hex
        except ValueError:
            continue
        if not child.is_symlink() and os.path.lexists(child / registry_files.COPY_DIR_NAME):
            found[scan_hex] = child
    return found


def _ended_scans(held: dict[str, Path], now: datetime) -> dict[str, float]:
    """Of these scans, the ones that ended before the grace, and the ones this
    database does not know whose copies are as old as the workspace cleaner
    asks of such a folder. With the time each ended; for an unknown one, the
    time its workspace last changed."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(Scan.id, Scan.status, Scan.completed_at).where(
                Scan.id.in_([uuid.UUID(hex=h) for h in held])
            )
        ).all()
    known = {scan_id.hex for scan_id, _, _ in rows}
    ended = {
        scan_id.hex: completed_at.timestamp()
        for scan_id, status, completed_at in rows
        if status in _TERMINAL_STATUSES
        and completed_at is not None
        and completed_at < now - _COPIES_GRACE
    }
    oldest = now.timestamp() - 2 * workspace_orphan_max_age_seconds()
    for scan_hex in set(held) - known:
        try:
            if (held[scan_hex] / registry_files.COPY_DIR_NAME).lstat().st_mtime < oldest:
                ended[scan_hex] = held[scan_hex].lstat().st_mtime
        except OSError:
            continue
    return ended


def _claim_attempt(folder: Path, ended: float, now: float) -> bool:
    """Whether to start a container for this scan now; records that it is.

    What one container could not hand over, the next one five minutes later
    will not either. The wait is as long as the scan had been over at the last
    attempt, so it doubles, up to a day. That time is kept as the modification
    time of the copies' folder: it outlives a restart and goes with the folder.
    """
    mark = folder / registry_files.COPY_DIR_NAME
    last = mark.lstat().st_mtime
    # One in the future is from a clock that was wrong.
    if last <= now < last + min(last - ended, _MAX_WAIT_SECONDS):
        return False
    os.utime(mark, (now, now), follow_symlinks=False)
    return True


def _remove_copies(
    scan_hex: str, folder: Path, backend: Any | None, *, ended: float, now: float
) -> bool:
    """Remove the copies of a scan with no container left; whether they are gone."""
    if registry_files.remove(folder):
        return True
    # Root's files, from a stage 1 that was killed: handed over, then removed.
    try:
        if not _claim_attempt(folder, ended, now):
            return False
        if not engine.take_ownership(folder, scan_hex, backend):
            return False
    except Exception:  # noqa: BLE001 - the other scans are still to be looked at
        log.warning("bomlens_registry_copies_not_handed_over", scan_id=scan_hex, exc_info=True)
        return False
    return registry_files.remove(folder)


def reclaim_registry_copies(backend: Any | None = None, *, now: datetime | None = None) -> int:
    """Remove the registry file copies a killed worker left; the count removed.

    A run removes its own copies. One whose worker was killed cannot, and the
    workspace cleaner takes the folder only hours later. A copy goes here when
    its scan ended a while ago and no engine container of it is left. The age
    of the folder says nothing about a scan this database knows: a restore run
    may still need it.
    """
    held = _scan_dirs_with_copies(Path(workspace_root()))
    if not held:
        return 0
    moment = now or datetime.now(UTC)
    ended = _ended_scans(held, moment)
    if not ended:
        return 0
    try:
        client = backend or engine.engine_backend()
        listed = client.list_engine_containers(engine.instance_labels())
    except Exception:  # noqa: BLE001 - not knowing what runs, nothing is removed
        log.warning("bomlens_registry_copies_not_checked", exc_info=True)
        return 0
    if any(c.scan_id is None for c in listed):
        # Whose it is cannot be told; the reaper removes it first.
        return 0
    removed = 0
    for scan_hex in sorted(ended.keys() - {c.scan_id for c in listed}):
        # A copy that stays is logged, and found again by the next run.
        if _remove_copies(
            scan_hex, held[scan_hex], client, ended=ended[scan_hex], now=moment.timestamp()
        ):
            removed += 1
            log.warning("bomlens_registry_copies_reclaimed", scan_id=scan_hex)
    return removed


#: What the runner package calls the file that hands a container its settings.
#: It is there while ``docker create`` runs, which gets two minutes.
_ENV_FILE_PREFIX: Final = "bomlens-env-"
_ENV_FILE_MAX_AGE_SECONDS: Final = 600


def remove_env_files(*, now: float | None = None) -> int:
    """Remove the env files a killed worker left; the count removed.

    Only this user's own regular files with the runner's prefix: the folder can
    be the host's ``/tmp``, where anybody may put a file or a link of that name.
    """
    oldest = (time.time() if now is None else now) - _ENV_FILE_MAX_AGE_SECONDS
    removed = 0
    try:
        with os.scandir(tempfile.gettempdir()) as entries:
            named = [entry for entry in entries if entry.name.startswith(_ENV_FILE_PREFIX)]
    except OSError:
        log.warning("bomlens_env_files_not_listed", exc_info=True)
        return 0
    for entry in named:
        try:
            found = entry.stat(follow_symlinks=False)
            if (
                stat.S_ISREG(found.st_mode)
                and found.st_uid == os.geteuid()
                and found.st_mtime < oldest
            ):
                os.unlink(entry.path)
                removed += 1
        except FileNotFoundError:
            continue
        except OSError:
            log.warning("bomlens_env_file_not_removed", exc_info=True)
    if removed:
        log.warning("bomlens_env_files_removed", count=removed)
    return removed


@worker_ready.connect  # type: ignore[misc]
def _on_worker_ready(**_: Any) -> None:
    remove_env_files()


@celery_app.task(  # type: ignore[misc]
    name="trustedoss.bomlens_engine_reaper",
)
def bomlens_engine_reaper_task() -> dict[str, Any]:
    """Celery entry point (engine queue, see ``tasks.celery_app``)."""
    env_files = remove_env_files()
    counts = reap_engine_containers()
    # The containers of the runner before the package were Docker containers.
    legacy = remove_legacy_containers() if scan_engine_backend() == "docker" else 0
    copies = reclaim_registry_copies()
    return {
        **(counts or {}),
        "legacy_removed": legacy,
        "registry_copies_removed": copies,
        "env_files_removed": env_files,
    }


def enqueue_reap(app: Any | None = None) -> None:
    """Ask the engine worker to reap now (a cancelled scan). Best-effort."""
    try:
        (app or celery_app).send_task("trustedoss.bomlens_engine_reaper")
    except Exception:  # noqa: BLE001 - beat reaps within five minutes anyway
        log.warning("bomlens_reaper_enqueue_failed", exc_info=True)


__all__ = [
    "bomlens_engine_reaper_task",
    "enqueue_reap",
    "reap_engine_containers",
    "reclaim_registry_copies",
    "remove_env_files",
    "remove_legacy_containers",
]
