---
id: team-structure
title: Team structure
description: "Organize BomLens Portal Organizations, Teams, and roles: Super Admin / Team Admin / Developer / Viewer, project visibility, and when to split a team."
sidebar_label: Team structure
---

# Team structure

BomLens Portal models authorization as one **Organization**, many **Teams**, and four **Roles**. Projects belong to teams; roles are granted per team. The structure decides who can scan what, who can dispose approvals, and who sees which projects, so it is worth designing rather than growing by accident. This page helps you choose a team layout that matches how your engineering org actually works.

:::note Audience
`super_admin` laying out the organization at install time, and Team Admin deciding whether their team should split. Familiarity with the [RBAC model](../admin-guide/users-and-teams.md). RBAC is Role-Based Access Control: permissions attach to roles, not individuals.
:::

## The model, in one picture {#the-model}

```
Organization (one per deployment)
├── Super Admin        — system-wide: all /admin screens, create/delete teams, edit any project
├── Team A
│   ├── Team Admin     - manages Team A's projects, policy, API keys; disposes approvals
│   ├── Developer      - runs scans, triages findings in Team A's projects
│   └── Viewer         - reads Team A's projects, changes nothing
└── Team B
    └── ...
```

There is exactly one Organization per deployment. A user can hold a **different role in each team**, Team Admin in one, `developer` in another, because roles are additive across teams and evaluated per project by the project's owning team. See the full [role capabilities table](../admin-guide/users-and-teams.md#roles).

A team can also nest other teams under it, to any depth; see [Nested groups](../admin-guide/users-and-teams.md#nested-groups) for how to move one or create a subgroup, and how the permission cascade and the always-on license/gate policy walk each carry a role or a policy down from a parent. The guidance below (roles, visibility, and when to split) applies the same way whether a team sits at the root of the organization or several levels deep.

## Choosing roles {#roles}

Grant the least role that lets someone do their job:

| Role | Give it to | Not for |
|---|---|---|
| **`super_admin`** | The operators who run the deployment — install, upgrade, backup, Trivy DB, org-wide policy. | Ordinary engineers. A super-admin can read every team's data. |
| **Team Admin** | A team's tech lead or compliance owner: manages the team's projects, policy and API keys, and disposes approvals. A super admin adds and removes members. | Every engineer on the team. |
| **`developer`** | Engineers who scan and triage. | Anyone who only needs to read a report: give them `viewer`. |
| **`viewer`** | People who only read results: auditors, managers, engineers of other teams who consume a component. | Anyone who has to start a scan or triage a finding. |

:::caution Keep at least two super-admins
The portal refuses to demote or deactivate the *last* active `super_admin`, but that guard is a floor, not a plan. Always have a second super-admin so an off-boarding or a forgotten password never locks you out of `/admin`. See [last-super-admin protection](../admin-guide/users-and-teams.md#last-super-admin-protection).
:::

Grant `super_admin` sparingly; it is org-wide and bypasses team boundaries. Most compliance leads only need Team Admin on the teams they own.

## Project visibility {#visibility}

A project is visible to the members of the team that owns it, and to users who hold a role on a parent group when the permission cascade is on (see [Nested groups](../admin-guide/users-and-teams.md#nested-groups)). The project `visibility` field accepts one value, `team`, in this release, and there is no per-team default to set. [Projects](../user-guide/projects.md#visibility) is the reference page for it.

Visibility governs read exposure. Scanning needs `developer` or higher on the owning team, and editing the project or disposing approvals needs a Team Admin; a role held on a parent group counts too when the permission cascade is on. When several teams must see the same project, add the other teams' users to the owning team as `viewer`, or give them the `viewer` role on a parent group of the owning team. A role on a parent group reaches every team under it. Placing two teams under the same parent does not by itself let them see each other's projects.

## When to split a team {#when-to-split}

A team is the unit of ownership, visibility, and policy. Split when those three want to diverge — not merely because the headcount grew:

- **Different policy needs.** One group ships a redistributed binary (copyleft is a real risk) and another ships a closed SaaS (copyleft is often fine). A per-team [license policy](../reference/license-policies.md) only helps if they are separate teams.
- **Different approval authority.** Approvals are disposed by a Team Admin of the *owning* team. If team A must not sign off on team B's conditional-license usage, they need separate teams.
- **Visibility boundaries.** A confidential project should not be readable by unrelated engineers. Separate teams keep project visibility meaningful.
- **Independent membership churn.** Contractors or a partner team you on/off-board on a different cadence belong in their own team, so a membership change never touches your core team.

Reasons **not** to split: a shared component that several teams consume (give the other teams' users read access instead: the `viewer` role on the owning team or on its parent group), or a need that is really about position in the hierarchy rather than policy, visibility, or approval authority (nest a subgroup under the existing team instead of standing up an unrelated one; see [Nested groups](../admin-guide/users-and-teams.md#nested-groups)). Every extra team is another membership list and policy to keep current; split for a boundary, not for tidiness.

:::note One person, many teams
Because roles are per team, a platform engineer can be Team Admin on the shared-infra team and `developer` on a product team without a second account. Splitting teams does not fragment a person's access; add the membership at the right role instead.
:::

### A component shared across teams {#shared-components}

When the same dependency shows up in several teams' projects, each project raises its **own** approval request — verdicts do not propagate, because the same license can carry different obligations under different distribution models. That is deliberate; see [cross-project approvals](../user-guide/approvals.md#cross-project-approvals). If you want one ruling to apply everywhere, either dispose each project's request and reference the originating decision, or encode the verdict as a license override in the org-default policy so every team inherits it.

## Verify it worked

<!-- docs-uat: id=bp-team-structure-review kind=manual tier=manual -->
Review the layout you chose:

<!-- docs-uat: id=bp-team-structure-1 kind=manual tier=manual -->
1. Every person holds the least role that lets them work: `viewer` to read only, `developer` to scan and triage, Team Admin only to manage policy, API keys, or approvals.
<!-- docs-uat: id=bp-team-structure-2 kind=manual tier=manual -->
2. At least two active `super_admin` accounts exist.
<!-- docs-uat: id=bp-team-structure-3 kind=manual tier=manual -->
3. Each project belongs to the team that triages it, and other teams read it through a `viewer` role on that team or on its parent group, not by being merged into one team.
<!-- docs-uat: id=bp-team-structure-4 kind=manual tier=manual -->
4. Teams that need different license policy or different approval authority are actually separate teams, and a person needing access to several teams is added to each at the right role rather than promoted to `super_admin`.
<!-- docs-uat: id=bp-team-structure-5 kind=manual tier=manual -->
5. A shared dependency's approval verdicts are handled per project (or encoded once in the org-default policy) — you are not expecting them to propagate.

## See also

- [Users & teams](../admin-guide/users-and-teams.md) — roles, membership, last-super-admin protection, team creation
- [Users & teams — roles](../admin-guide/users-and-teams.md#roles) — the full capability table
- [Users & teams: nested groups](../admin-guide/users-and-teams.md#nested-groups) - moving a team, creating a subgroup, the permission cascade
- [Approvals — cross-project approvals](../user-guide/approvals.md#cross-project-approvals) — why verdicts do not propagate
- [Policy design](./policy-design.md) — org-default vs per-team policy
