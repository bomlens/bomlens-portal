---
id: usage
title: Scan usage
description: Read scans per month, failure rate, waiting and running time, stage durations and storage by project, to size workers and disk.
sidebar_label: Usage
---

# Scan usage

**/admin/usage** (super admin only) answers the questions behind "how many workers and how much disk": are scans growing month by month, how many fail, how long they wait, which stage is slow, and which projects take the space. The scans running now are on [**/admin/scans**](./scan-retention.md) and the disks as a whole on [**/admin/disk**](./disk-and-health.md).

The page reads `GET /v1/admin/usage?months=N`. `months` is 1 to 12 and 6 when left out. The screen offers 3, 6 and 12 and keeps the choice in the address.

## By month

The month figures are two tables: the counts and failure rate, then the waiting and running times.

A month is a UTC calendar month, by the day the scan was created. The current month is marked **In progress**.

| Column | Meaning |
|---|---|
| Scans, Source, Container, SBOM | Scans created in the month, deleted ones included. |
| Succeeded, Failed, Cancelled | How the finished ones ended. |
| Unfinished | Queued or running now. |
| Unverifiable | Deleted scans whose outcome was not recorded. |
| Failure rate | Failed divided by succeeded plus failed. Cancelled, unfinished and unverifiable scans are not in it. |
| Wait | From creation to start: median and 95th percentile. |
| Run | From start to end, for succeeded and failed scans: median and 95th percentile. |

With fewer than 10 samples a percentile reads **Too few samples**.

A scan that ran again after its worker was lost keeps its first creation time and takes the start time of the last attempt. The lost attempt counts as waiting, not as running.

### Deleted scans

[Scan retention](./scan-retention.md) reclaims succeeded scans first, so the scans still in the database would show too few scans and too many failures. The month is counted from the scans that still exist and from the audit log, where each deletion records the scan's status, kind and times.

What cannot be counted:

- A deletion made before this version recorded no status. A scan reclaimed as `superseded` counts as succeeded; any other counts as **Unverifiable**. Its month comes from the audit record of its creation.
- A scan deleted with its group leaves no deletion record. It counts as **Unverifiable**.
- A deletion with no record of the creation time is in no month. The page states how many there are.
- A scan started by a schedule, or by a webhook delivery that was retried, has no audit record of its creation. If it was deleted before this version, or went with its group, its creation cannot be traced and it may be missing.
- A scan reclaimed as `superseded` before this version recorded no start or end time, so it is not in the waiting and running times.

A month with any of the first three is marked **Incomplete**: its failure rate may leave scans out. A `superseded` deletion that has a record of its creation is the exception: it counts as succeeded and does not mark its month.

A month is also **Incomplete** when the audit log no longer reaches back to it, as after the [manual purge](./audit-log.md#retention): deletions it recorded can no longer be counted. The test is the oldest audit row against the day the organisation was set up, with seven days of leeway after that day (and none at the start of a month), so a new installation that is first used within a week is not marked. Rows removed from the middle of the log are not detected.

## By stage

Median and 95th percentile of each pipeline stage over the scans that **still exist**, from the most recent 3 months of the period (all of a shorter period). Stages that never finished and negative durations are left out. The stage names depend on the scan engine.

## Storage by project

The 20 projects whose scan artifacts have the largest recorded size, as of now, whatever period is selected. Archived projects are included and marked. **Without a size** counts artifacts whose size was not recorded, so the total is too low by that much. A recorded size can remain after a cleanup task removed the file. The space taken by database rows is not included; it cannot be split by project.

## Sizing workers and disk

- **Workers.** A 95th percentile wait that grows while run time stays level means scans queue for a free worker: add workers. Waiting and running time rising together points at slow scans; the stage table shows which step.
- **Disk.** Compare the projects at the top with the workspace usage on [**/admin/disk**](./disk-and-health.md). Shorter [retention](./scan-retention.md) reclaims artifacts of superseded scans.
- **Failures.** A rising failure rate is a reason to open the failed scans on [**/admin/scans**](./scan-retention.md), not to add capacity.

A report that takes a second or more is answered again for 60 seconds by the API process that built it, so another process may count it again. The page shows when it was counted.

Each statement of the report stops after 5 seconds and the request answers 503. The page does not retry it and asks you to choose a shorter period, or to try again later when 3 months, the shortest offered, is already selected.
