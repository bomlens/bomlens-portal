---
id: license-policies
title: License policies
description: Per-team and per-organization dynamic license policy — override categories, exceptions, and gate posture, with the REST API.
sidebar_label: License policies
---

# License policies

A **license policy** lets a team (or the whole organization) customise how SPDX
license identifiers map to the risk categories `allowed`, `conditional`, and
`forbidden`. Without a policy the portal classifies licenses against a fixed,
built-in catalog. A policy makes that classification *data* you can edit at
runtime — no redeploy.

:::note What a policy changes
An effective, enabled policy changes the gate's forbidden-license verdict for
its team. You edit it in the portal ([Editing policies in the
portal](#editing-policies-in-the-portal)) or over the API, and the gate reads it
on its next evaluation ([Dynamic gate evaluation](#dynamic-gate-evaluation)).
:::

## Scopes

A policy exists at exactly one of two kinds of scope:

| Scope | `team_id` | Applies to | Who can write |
| --- | --- | --- | --- |
| **Group** | set | that one group (team) | Team Admin (`group_admin`) of the group, or `super_admin` |
| **Org default** | `null` | every group in the org with no applicable group policy | `super_admin` only |

At most one org-default policy exists per organization, and at most one policy
per group. Re-`PUT`ting a scope **updates** the existing row (idempotent upsert).

### Effective policy resolution

Groups nest without limit: a team can sit under a division, which sits under
another division, and so on up to the organization's root. A team's
**ancestor chain** is itself plus every group above it, nearest first, ending
at the root. The effective policy for a team is resolved by walking that
chain:

1. the team's own policy, **if present and enabled**, else
2. its nearest ancestor group's policy, **if present and enabled**, else
3. the next ancestor up, and so on until the root, else
4. the org-default policy, **if present and enabled**, else
5. nothing (the team falls back to the built-in static catalog).

The deepest (nearest to the team) **enabled** policy in the chain wins
**wholesale**; resolution does not merge fields from two different scopes. The
one thing added to it are the [license exceptions of groups](#group-exceptions).
A disabled or absent policy at one level simply falls through to the next
ancestor; it does not stop the walk or fall straight to the org default. For
a deployment that never nests a group below the organization's root, this is
exactly the old two-tier "team, then org" behaviour, because such a team's
chain has only one entry before the org default.

Setting `enabled: false` disables a policy without deleting it, so a group can
turn dynamic policy off and back on without re-authoring it. The chain then
simply continues to whichever ancestor (or the org default) is next.

### License exceptions of a group {#group-exceptions}

A single license exception can be added to a group at any time, on the
**Compliance** tab of a project or with `POST .../exceptions`. Where it is kept
depends on the group:

- **The group has a policy of its own**: the exception goes into that policy.
- **The group has none**: the exception is kept with the group. The group stays
  under the policy above it, or under the built-in catalog, and only the license
  the exception names is judged differently. Removing it restores the earlier
  result.

An exception kept with a group applies to the group and to the groups below it, up
to the first group that has an enabled policy of its own.

Saving a policy for the group, in the portal or with `PUT`, replaces the group's
exceptions as a whole, like the rest of the policy: the ones in the request go into
the policy, and the ones left out end. The exceptions of the groups above are not
touched.

An exception names one license. The build gate reads an expression such as
`GPL-2.0-only AND MIT` license by license, so a new exception for the whole expression,
also one with `OR` or `WITH`, answers `422` with the licenses in it as
`exception_licenses`. Add one for each license that needs it. Of licenses joined by `OR`,
one is enough, unless `compound_operator_strategy` has `OR` as `most_restrictive`. An
expression stored earlier stays and can be saved again or removed, but does not apply:
it is listed with the reason `expression`. A name that cannot be read as an SPDX
expression, such as `GPL-2.0-only, MIT`, matches no license, and its exception is listed
with the reason `unreadable`.

When the policy in effect forbids the license, the exception needs an `expires_at`
within `LICENSE_WAIVE_MAX_DAYS`, also when that policy belongs to a parent group or
to the organization. The `422` names whose policy it is. An exception added without
such a date, while the license was not forbidden, stops applying once the policy in
effect forbids the license. Add it again with a date. Where no policy applies, a
license is forbidden when the portal has stored it as forbidden.

Where no policy applies, an exception for one part of an expression such as
`GPL-3.0-only AND LicenseRef-Vendor` leaves the other parts as strict as the whole was
when the catalog does not know them. Add an exception for each such part. An SPDX
exception after `WITH`, as in `GPL-2.0-only WITH Classpath-exception-2.0`, is not a
license: a policy exception for the license before it is enough when that license is why
the whole is forbidden. Any other name after `WITH` counts as a license. Where a policy
applies, a name the catalog does not know, also one after `WITH`, has the category that
`unknown_license_category` gives.

While the group's own policy is disabled, adding an exception answers `409`: enable
the policy or delete it first. Removing an exception is possible at any time. An
exception from a parent group can be removed only there.

## Policy fields

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string \| null | Display label for the UI. |
| `category_overrides` | object | SPDX id → `allowed` \| `conditional` \| `forbidden`. Replaces the catalog verdict for that exact id. |
| `license_exceptions` | array | Explicit exceptions. Each forces the matched license to `allowed`. |
| `malicious_exceptions` | array | Time-boxed exceptions for packages the malicious snapshot flags. Gate count only. |
| `unknown_license_category` | enum | Posture for licenses absent from the catalog and the override map. Default `conditional`. |
| `compound_operator_strategy` | object | How a compound SPDX expression (`A AND B`, `A OR B`, `A WITH exc`) is resolved. |
| `enabled` | bool | Master toggle. `false` → policy ignored during resolution. |

### `category_overrides`

```json
{
  "MPL-2.0": "forbidden",
  "EPL-2.0": "conditional",
  "MIT": "allowed"
}
```

### `license_exceptions`

Each entry needs `spdx_id` and `reason`. `expires_at` (RFC 3339) lets
the gate treat an exception as expired. It is optional, except for an exception on a
license that resolves to `forbidden`: there it is **required** and must be at most
`LICENSE_WAIVE_MAX_DAYS` days ahead (default 90), otherwise the request fails with `422`; `component_purl` (optional) scopes the exception
to a single component instead of every component carrying the license.

```json
[
  {
    "spdx_id": "GPL-3.0-only",
    "reason": "legal-approved waiver TICKET-123",
    "expires_at": "2027-01-31T00:00:00Z",
    "component_purl": "pkg:pypi/somepkg@1.2.3"
  }
]
```

### `malicious_exceptions`

Each entry needs `component_purl`, `reason` and `expires_at` — the expiry is
**required** here, unlike a license exception. It must carry a timezone (for
example `Z`) and be at most `MALICIOUS_WAIVE_MAX_DAYS` days ahead (default 30),
otherwise the request fails with `422`. Entries that have already expired are
removed from the policy when it is next saved. A license exception can reasonably be
permanent: counsel cleared the dependency and the answer will not change. A
[malicious flag](../user-guide/components-and-licenses.md#known-malicious-packages)
always resolves — either the advisory is wrong, in which case challenging it
upstream drops the package from the next snapshot, or it is right, in which case
the package has to go. An open-ended exception would only park that decision out of
sight.

```json
[
  {
    "component_purl": "pkg:npm/some-package",
    "reason": "advisory challenged upstream, TICKET-456",
    "expires_at": "2027-01-15T00:00:00Z"
  }
]
```

The exception removes the component from the **build gate count only**. Its badge,
its place in the `?malicious=true` filter and its drawer row are unchanged — this
defers a block while you sort the advisory out, it does not retract the finding.
Matching is on the base purl, so an entry pasted with a version still applies.

A `PUT` without `malicious_exceptions` keeps the entries the policy has, and so does
saving in the portal, which shows how many have not expired and when the last one does. It shows those of a
disabled policy too: they apply again once the policy is enabled.
To remove them, send the list without them, or an empty list.

### `compound_operator_strategy`

```json
{
  "AND": "most_restrictive",
  "OR": "least_restrictive",
  "WITH": "most_restrictive"
}
```

Values are `most_restrictive` or `least_restrictive`. The default keeps the most
restrictive sub-license for `AND` / `WITH`, and the least restrictive for `OR`
(the usual reading of a dual-licensed dependency). A partial object is merged
with the defaults — you only send the operators you want to change.

## Editing policies in the portal

The **Policies** screen (sidebar → **Policies**, route `/policies`) is the
no-code way to author a policy — it drives the same REST API documented below.

Before you pick a team, the screen shows the **Built-in rules in effect** panel:
the Allowed, Conditional, and Forbidden categories with example licenses, and
the default build gate (a build fails on an open critical vulnerability, a
component with a forbidden license or a known-malicious package). It is read-only and applies to every team
until a policy overrides it. The examples are a summary; the full catalog is
longer.

1. **Pick a scope.** Use the **Team** picker in the toolbar and click **Edit team
   policy**, or click any row in the policies table to edit that scope. A
   `super_admin` additionally sees **Edit org default** for the organization-wide
   fallback. The selected scope is encoded in the URL
   (`/policies?policy=team:<id>` / `?policy=org:<id>`), so a bookmark or a hard
   reload reopens the same editor. **Edit team policy** stays disabled until a
   team is picked, and the hint beside it says so. The same drawer also holds
   the team's **Build gate** settings, below the license policy fields.
2. **Edit in the drawer.** The editor slides in from the right and exposes every
   field:
   - **Policy enabled** — master toggle. Off ⇒ the team falls back to the org
     default or the static catalog without losing the policy's contents.
   - **Name** — an optional display label.
   - **Uncataloged license posture**: the category for a license in neither the
     catalog nor the overrides.
   - **Compound expression strategy** — the `AND` / `OR` / `WITH` resolution.
   - **Category overrides** — add / edit / remove rows mapping an SPDX id to a
     category.
   - **License exceptions**: add / remove exceptions (SPDX id + reason required;
     optional expiry date and component PURL).
     An exception that is not in effect says why. The list also holds the
     exceptions the team had before it had a policy; saving puts them into it.
   - **Exceptions from parent groups**: shown when there are any
     [from a group above the team](#group-exceptions). They are read-only here and
     are not saved with the policy.
3. **Save or reset.** **Save policy** issues the upsert `PUT`; **Reset to default**
   (team scope only) deletes the team policy via `DELETE`, reverting to the org
   default / static catalog. Validation failures from the server (oversized maps,
   bad identifiers) surface as an error toast.

### Who can edit

| Role | Team policy | Org default |
| --- | --- | --- |
| `super_admin` | any team | yes |
| `group_admin` (of the team) | that team | no |
| team member from Viewer up (not admin) | **read-only** | no |

A team member who is not a Team Admin, from Viewer up, can open the editor to
view the **effective** policy, but every control is disabled and a read-only
notice is shown. The read answers `403` only to someone outside the team.

## Gate policy by check {#gate-policy-by-check}

Where the [check policies API](check-policies-api.md) is on (the default;
`CHECK_POLICIES_WRITE_ENABLED=false` turns it off), `/policies` has a **Gate policy by check**
table for a group or for the organization. Each security check shows its
enforcement, blocking severity and behavior on a missing run, and under each
value where it comes from: this group, a parent group, the organization, or the
built-in default. A value the organization floor overrides says so.

**Edit** changes the rows of one check. A field left on **Inherit** takes the
value from above. When an edit would weaken the policy, the dialog names the
fields. If the organization asks for a second person, saving opens a
[change request](../user-guide/approvals.md#change-requests) and the dialog says
that nothing has changed yet. The build gate thresholds of a team behave the
same way. License policies do not: a category override, a license exception or a
`malicious_exceptions` entry applies as soon as it is saved, also when it weakens
the gate. See [what waits for approval](change-requests-api.md#what-waits).

## Dynamic gate evaluation

The build-blocking gate (see [CI integration](../ci-integration/github-actions.md))
blocks a build when a project has at least one **forbidden-licensed** component.
With **no** effective policy, "forbidden" means the license category the scanner
persisted at scan time against the built-in catalog. [Exceptions kept with a
group](#group-exceptions) are taken off that result.

When the project's owning team has an **effective, enabled** policy, the gate
re-classifies each component's license expression **dynamically** before
counting:

1. Each component's stored SPDX expression is parsed by a hardened
   compound-SPDX evaluator (single id, `A AND B`, `A OR B`, `A WITH exc`,
   parentheses, nesting).
2. Each operand id is resolved through the policy in order: a matching,
   non-expired **exception** (forces `allowed`) → an explicit
   **override** → the built-in catalog → the **`unknown_license_category`**
   posture for anything uncatalogued.
3. Operands are folded with the per-operator
   **`compound_operator_strategy`** (`AND`/`WITH` most-restrictive, `OR`
   least-restrictive by default).
4. A component whose expression resolves to `forbidden` is counted; a positive
   count fails the gate.

So a team can, for example, **forbid** a normally-allowed license, **add an exception** for a
normally-forbidden one for a single dependency, or read a dual-license `A OR B`
permissively — all without a redeploy. Disabling the policy (`enabled: false`)
or deleting it reverts the gate to the static catalog.

### Robustness

License expressions come from scanner output and dependency metadata — untrusted
input. The evaluator is bounded and fails safe: it never hangs and never errors
out the gate. An expression that is too long, nested too deeply, has too many
tokens, is unbalanced, or contains control characters is **not** parsed; the
component is treated with the policy's `unknown_license_category` posture and a
warning is logged. The bounds are: max **4096** characters, max **64**
parenthesis nesting levels, max **1024** tokens.

## API

All endpoints are rooted at `/v1/license-policies`, require a JWT, and return RFC
7807 `application/problem+json` on any error.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `PUT` | `/v1/license-policies/teams/{team_id}` | `group_admin` | Create / update a team policy. |
| `GET` | `/v1/license-policies/teams/{team_id}` | team member (Viewer up) | Read the **effective** policy for the team. |
| `GET` | `/v1/license-policies/teams/{team_id}/exceptions` | team member (Viewer up) | List the license exceptions on the team: its own, those of the groups above it and those of the policy in effect. |
| `POST` | `/v1/license-policies/teams/{team_id}/exceptions` | `group_admin` | Add one license exception (same spdx id and purl updates it). A team without a policy of its own stays under the one above. |
| `DELETE` | `/v1/license-policies/teams/{team_id}/exceptions` | `group_admin` | Remove one license exception of the team. |
| `DELETE` | `/v1/license-policies/teams/{team_id}` | `group_admin` | Reset (delete) the team policy. |
| `PUT` | `/v1/license-policies/org/{organization_id}` | `super_admin` | Create / update the org-default policy. |
| `GET` | `/v1/license-policies/org/{organization_id}` | `super_admin` | Read the org-default policy. |
| `GET` | `/v1/license-policies` | authenticated | Paginated list of visible policies. |

The team `GET` returns the **effective** policy (the team's own, else the nearest parent group's, else the org default)
and `404`s when neither applies and the team has no exceptions of its own. That `404` means "no policy, falls back to the
static catalog", not an error. The org endpoints are super-admin only and
existence-hide (a non-super-admin sees `404`).

The team `GET` and the `POST` and `DELETE` of an exception give the same answer: the
effective policy, with two more fields.

- `applied_exceptions` lists every exception on the team. Each has the `group_id` it
  belongs to (`null` for the organization default policy), its `source` (`policy`, or
  `group` for one kept with a group), `in_force`, and `not_in_force_reason`:
  `expired`, `no_expiry` or `expiry_too_far`. The last two are for a license the
  policy forbids.
- `policy_in_effect` is `false` when no policy applies but the team has exceptions of
  its own. `id` is then the team's id, the times are those of its exceptions, and the
  other fields have the built-in values.

`license_exceptions` holds those of the policy and the team's own, not those of the
groups above, so an answer can be changed and written back with `PUT`.
`GET .../exceptions` answers with `team_id` and, as `license_exceptions`, the entries
of `applied_exceptions`, also for a team without a policy.

### Example

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and `TEAM_ID` come from [Get a token and the IDs](./api-overview.md#get-a-token-and-ids).

```bash
curl -X PUT https://<your-host>/v1/license-policies/teams/$TEAM_ID \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "name": "Engineering policy",
        "category_overrides": {"MPL-2.0": "forbidden"},
        "license_exceptions": [
          {"spdx_id": "GPL-3.0-only", "reason": "legal waiver TICKET-123",
           "expires_at": "<a date within 90 days, RFC 3339, e.g. 2027-01-31T00:00:00Z>"}
        ],
        "unknown_license_category": "conditional",
        "enabled": true
      }'
```

`GPL-3.0-only` is a forbidden license, so this example carries an `expires_at`. Replace
the placeholder with a real date.

The full request / response schemas (with examples) are in the [API reference](pathname:///reference/api). See also the [license classification table](../user-guide/components-and-licenses.md)
for the built-in catalog the policy overrides.
