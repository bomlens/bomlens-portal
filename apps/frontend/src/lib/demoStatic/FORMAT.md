# Static demo data bundle format

The static demo build (`VITE_DEMO_DATA_BASE` set) answers API requests from a
folder of captured responses instead of a server. This file is the contract
between the reading side (`adapter.ts`, `key.ts`) and whatever writes the
bundle (the capture script). Both sides test against `key-vectors.json`.

## Layout

```
<VITE_DEMO_DATA_BASE>/
  manifest.json           {"format": 1, "captured_at": "<ISO UTC time>"}
  explore/<sha256>.json   responses as the super admin
  dev/<sha256>.json       responses as the developer
```

`captured_at` is taken after the last response was received. The browser moves
every captured time forward by the time since `captured_at`, so an earlier value
would leave later responses dated in the future. The list engine also uses it as
the "now" of the `unused_days` filters.

The folder names are the role names in `src/lib/staticDemo.ts`
(`STATIC_DEMO_ROLES`). Each role folder must contain that role's `GET /auth/me`
response; signing in reads the user id from it.

## Request key

For a request, build the canonical key and name the file after the lower-case
hex SHA-256 of its UTF-8 bytes.

```
<METHOD> <path>[?<query>]
```

- `METHOD` in upper case.
- `path` is the request path without the API base (`/v1/projects`, not
  `http://host/v1/projects`). Split it on `/`, percent-decode each segment
  once, encode it again with JavaScript's `encodeURIComponent`, and join with
  `/`. A segment that does not decode (a malformed escape) is encoded as
  written.
- `query` is the request's query string as sent. Split on `&`, skip empty
  parts, split each part on the first `=` (no `=` means an empty value),
  replace `+` with a space, decode each side once (same rule for malformed
  escapes), and encode each side with `encodeURIComponent`. Sort the encoded
  pairs by key and then by value using plain string comparison, and join with
  `&`. Repeated keys stay repeated. Leave out `?` when there are no pairs.
- A fragment is ignored.

`encodeURIComponent` leaves `A-Z a-z 0-9 - _ . ! ~ * ' ( )` unescaped and
writes escapes in upper case. In Python that is
`urllib.parse.quote(s, safe="-_.!~*'()")`. Python's `unquote` does not fail
on a malformed escape, so the capture side has to detect one itself.

## Stored response

Each file is one JSON object:

```json
{
  "status": 200,
  "headers": { "content-type": "application/json" },
  "body": { "items": [] }
}
```

- `status` is required and is returned as is, including 404 and other
  non-2xx answers the capture expected (a developer asking for an admin
  screen, an unsigned scan's signature bundle).
- `headers` is optional. Keep `content-type` and `content-disposition` when
  the response had them; downloads read the file name from the latter.
- The body is in exactly one of `body` (a JSON value, stored parsed),
  `body_text` (text, such as a scan log or CSV) or `body_base64` (binary,
  such as a PDF). Leave all three out for an empty body.

## Full lists

For every list in `lists.json` the bundle also holds the whole list, stored
under the request key of the list's path with the single query pair
`static_demo_list=full` (for example `GET /v1/scans?static_demo_list=full`).
The capture fetches it page by page with the paging rules and fixed query in
`lists.json` and stores the first page's body with its row list replaced by
every row. A role that is refused the list (a developer's 404 on an admin
list) gets that refusal stored instead.

A list entry can name `derived` filters, query pairs that no field of a row
can decide (the project list's `gate=blocked`, `kev_due=1` and `stale=1`,
which depend on the latest scan, the team's policy and the clock). For each
one the capture pages through the list again with the fixed query plus that
pair, and stores the ids of the rows the server returned in the full list's
body under `static_demo_derived`, keyed by the pair. The browser narrows the
rows to those ids. A full list without them cannot answer the filter, and a
capture that cannot read one of them stores no full list at all.

A list request with no file of its own is answered from the full list by
the handler in `lists/` named in `lists.json`. A query the handler cannot
answer the server's way is treated as a missing file.

A list paged by cursor (`"style": "keyset"`) is fetched by following the
server's `next_cursor` until it is null. The browser answers it with cursors
of its own (`static:<position>`), which only it reads back; it refuses the
server's.

## Dates

`manifest.json` holds the capture time. Dates of system events in JSON
answers that are not downloads (the keys in `timeShift.ts`) are moved
forward by the time since then. A bundle without the manifest is served
unshifted.

## Answered without the bundle

`GET /health`, `POST /auth/login|refresh|logout`, `GET /auth/oauth/providers`
and `POST /v1/client-errors` are answered by the adapter itself, and every
other write gets the read-only demo 403. A capture does not need files for
these. A GET with no file is answered with 404 and logged with
`console.error`, which is how a missing capture shows up.
