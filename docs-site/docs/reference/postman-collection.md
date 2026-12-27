---
id: postman-collection
title: Postman collection
description: A ready-to-import Postman collection covering every endpoint, generated from the OpenAPI spec, with a runnable login → project → scan → SBOM scenario.
sidebar_label: Postman collection
---

# Postman collection

Download: [`bomlens-portal.postman_collection.json`](/postman/bomlens-portal.postman_collection.json)

Generated from the same [OpenAPI spec](./api-overview.md) as the Swagger UI and Redoc reference, so every path of the default installation's schema is in here. Endpoints of features that are off by default (services, change requests, check policies, gate verdicts, deployment records, code host connections and similar) are not, because the schema is generated without them. This is for trying a call without writing a client first, not a replacement for the spec.

:::note Audience
Engineers exploring the API by hand, or building a Postman/Newman-based smoke test before writing real integration code.
:::

## Import it

**Postman**: File → Import → paste the URL above (or the downloaded file) → Import.

**Insomnia**: Insomnia reads Postman v2.1 collections directly. Application menu → Preferences → Data → Import Data → From File.

## Set your environment first

The collection ships two collection variables you fill in before anything else works:

| Variable | What to put there |
|---|---|
| `baseUrl` | Your deployment's URL, no trailing slash (for example `https://<your-host>`). The collection ships with the placeholder `https://trustedoss.example.com`; replace it with your own address. |
| `bearerToken` | A JWT access token. A `tos_...` [API key](../admin-guide/api-keys.md) works only for the [endpoints that accept one](../reference/api-overview.md#api-key-endpoints). Leave empty and run **Login** first (below) to fill it in automatically. |

In Postman: collection name → **Variables** tab → **Current value** column.

## The four-step scenario

Every endpoint is here individually, grouped by tag exactly like Redoc. Four of them are additionally wired into a runnable chain: each one's response feeds the next request via collection variables, so running them top to bottom against a real deployment does something rather than just showing you the shape of a call.

1. **Login** (`auth` folder): the example body is the project's published demo login (`admin@demo.trustedoss.dev`, works against a `seed_demo`-seeded instance). On success, a test script captures `access_token` into `bearerToken`, so every later request authenticates automatically.
2. **Create a project** (`projects` folder): example body is a filled-in `checkout-service` project; you still need to replace `team_id` with a real one (see [Projects](../user-guide/projects.md)). On success, its `id` is captured into `projectId`.
3. **Trigger a scan for the project** (`projects` folder, because the operation is tagged `projects`): uses `{{projectId}}` from step 2, body `{"kind": "source"}`. Captures the new scan's `id` into `scanId` (not polled here, a scan runs for minutes; poll `GET /v1/scans/{{scanId}}` yourself, or watch the portal UI).
4. **Export SBOM for the project's latest succeeded scan** (`sbom` folder): uses `{{projectId}}`, `format=cyclonedx-json`. Works once step 3's scan has actually succeeded.

An account with multi-factor authentication turned on cannot sign in with step 1: the login answers `202` with an `mfa_token` instead of a token, and the second call to `POST /auth/mfa/verify` is not part of the chain. Send that call yourself and paste the access token into `bearerToken`; see [authentication](./api-overview.md#authentication).

Every other request in the collection needs `{{bearerToken}}` set the same way but has no example values wired to a chain. Fill in its path/query parameters yourself, same as reading the endpoint straight off Redoc.

## Regenerating it

CI fails when the committed OpenAPI spec does not match the code, or the committed collection does not match the spec. The published docs site also regenerates both on every deploy. After a change to the API, regenerate both files and commit them; start with the OpenAPI spec, because the collection is built from it. Run these from the repository root on Python 3.12, with the backend's Python dependencies installed.

```bash
python scripts/dump_openapi.py
npm --prefix tools/postman ci
node tools/postman/dump_postman_collection.mjs
```

## See also

- [API overview](./api-overview.md): auth, pagination, error shape.
- [API keys](../admin-guide/api-keys.md): issuing the credential `bearerToken` holds.
