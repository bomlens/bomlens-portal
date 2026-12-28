---
title: Services
description: Group the projects you run into services, see their security checks and most urgent findings, and track changes to exposure and environment.
sidebar_label: Services
---

# Services

A service is something you run, such as a web shop or a payments backend. It
belongs to one owner group and is built from projects of that group or of a
group below it. The **Services** pages list them and show, for each one, what
its projects check and what to look at first.

<!-- docs-uat: id=services-guide-login kind=ui harness=login(dev@demo.trustedoss.dev,DemoTest2026!) tier=nightly -->
Sign in to the portal.

:::note Off by default
Services are turned on by `SERVICES_ENABLED`, which is off by default and not
supported before 0.31.0. See the [Services API](../reference/services-api.md).
:::

<!-- docs-uat: id=services-guide-hidden-when-off kind=ui harness=servicesHiddenWhenOff tier=nightly -->
While it is off, the sidebar has no **Services** entry and the `/services`
address answers like any address that does not exist.

## The list {#list}

Open **Portfolio > Services**. The list shows every service whose owner group
you can reach: name, owner group, owner team, exposure, environment and the
number of linked projects you can see.

## Creating and changing a service {#manage}

A Team Admin of the owner group and super admins see **New service**, **Edit**, **Link project** and
**Unlink**. Everyone else reads the same pages without them. With the group
cascade on, a Team Admin of a group above the owner group counts too: the
nearest group on the way up where you are a direct member decides your role.

1. Choose **New service**, pick the owner group, and give the service a name.
   Exposure, environment and data classification start as **Unknown**.
2. On the service page choose **Link project**, search by name, and link a
   project. Only projects of the owner group's tree can be linked. A project can
   belong to several services, for example a shared library.

Leaving exposure or environment unknown never lowers a priority: an unknown
value counts like an internet-facing production service. Changing a value to
**Internal** or **Non-production** can lower priorities, and the history marks
that change.

When your organization asks for approval of policy changes, such a change
does not apply when you save it. It becomes a
[change request](../reference/change-requests-api.md) that another Team Admin
of the owner group, or a super admin, has to approve, and the service keeps
its current values until then. The edit dialog then shows an optional
**Reason** field, recorded on the request for whoever decides it. After you
save, the dialog stays open with your values and says that a change request
was opened. Decide the request under **Approvals > Change requests** (see
[Change requests](approvals.md#change-requests)). Where the deployment has
change requests turned off (`CHANGE_REQUESTS_ENABLED`, on by default since 0.32.0), such a
change cannot be saved and the screen says why. Raising exposure or environment applies at once.
Save a change that needs approval on its own, without renaming or moving the
service in the same edit. Linking or unlinking a project in a way that lowers
its priority, such as unlinking it from its only internet-facing service,
also becomes a change request
([details](../reference/services-api.md#link-approval)).

## On a service page {#detail}

- **Linked projects**: only the projects you can see.
- **Security checks by project**: the state of the six checks of each linked
  project, the same states as on the project's [DevSecOps tab](./devsecops.md).
- **Highest priority open findings**: the ten most urgent findings that are
  new, being analyzed or exploitable, ordered by the tier they have **for this
  service**, then known exploitation and severity. The tier is computed from the
  service's exposure and environment, so the same finding can have another tier
  on another service. See [how priority is computed](./devsecops-findings.md#priority).
  This section needs the priority storage and findings features of the
  deployment; without them it says so.
- **Exposure and environment history**: the starting values and each later
  change, newest first, with a **Lowers priority** mark where it applies. Who
  made a change is shown only to a Team Admin of the owner group and super
  admins.
- **Reported deployments**: where `DEPLOYMENT_RECORDS_ENABLED` is on, this
  section lists the deployments that a person or CI reported for the linked
  projects (project, version, release or scan, who reported it and when). The
  portal shows what was reported and does not check that it is what runs. See
  the [deployment records API](../reference/deployment-records-api.md).

The checks and findings sections read at most the first 20 linked projects and
say so when there are more.

## In the static demo {#demo}

The public demo has one example service. The super admin role can create,
edit, link and unlink; the changes stay in your browser session, and each demo
role keeps its own copy.

## See also

- [What to fix first](./prioritisation.md)
- [Services API](../reference/services-api.md)
- [Findings](./devsecops-findings.md)
