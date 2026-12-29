---
id: private-ca
title: Private certificate authorities
description: Make scans and feeds work when your network uses an internal certificate authority or a TLS-intercepting proxy.
sidebar_label: Private certificate authorities
---

# Private certificate authorities

If your organisation runs its own certificate authority, or a proxy that
terminates TLS and re-signs it, the portal's outbound connections will not
verify until it trusts that authority. The symptom is usually a scan that fails
while cloning, or vulnerability feeds that stop refreshing.

This page is about that case. It is not about
[air-gapped operation](./vulnerability-data.md#air-gapped), where there is no
outbound connection to secure at all.

:::caution Git hosts on a private address
A certificate does not make every internal Git server reachable. A project whose
Git host resolves to a private address cannot be registered or scanned in this
release, whatever certificate it uses. See
["Repository URL is invalid"](../user-guide/projects.md#repository-url-is-invalid).
:::

## Two steps, in this order

1. Put the certificate inside the containers.
2. Point the tools at it.

Neither works alone, and the second one is where a correct-looking setup can
still be wrong, because the tools do not all read the same variable and the
same variable does not mean the same thing to all of them.

## Putting the certificate in {#putting-the-certificate-in}

First put the file on the host. It must hold your authority **and** the public
roots, concatenated. The next section says why. The first path below is the
public bundle of a Debian or Ubuntu host; on RHEL, Rocky and similar hosts it
is `/etc/pki/tls/certs/ca-bundle.crt`.

<!-- docs-uat: id=private-ca-bundle kind=shell ctx=host tier=manual waiver=needs-the-organisation-root-ca -->
```bash
sudo mkdir -p /etc/ssl/corp
cat /path/to/corp-root-ca.pem /etc/ssl/certs/ca-certificates.crt \
  | sudo tee /etc/ssl/corp/ca-bundle.pem >/dev/null
```

Create this file before you apply the override below. If the host path does not
exist when a container is created, Docker makes a directory there, and the
variables name something that is not a certificate.

Mount it read-only into the backend, both workers and beat, and set the
variables that point the tools at it in the same place. With Docker Compose,
add an override file next to `docker-compose.yml`:

```yaml
# docker-compose.override.yml
x-corp-ca-env: &corp-ca-env
  SSL_CERT_FILE: /etc/ssl/corp-ca.pem
  NODE_EXTRA_CA_CERTS: /etc/ssl/corp-ca.pem
  REQUESTS_CA_BUNDLE: /etc/ssl/corp-ca.pem
  GIT_SSL_CAINFO: /etc/ssl/corp-ca.pem

services:
  backend:
    volumes:
      - /etc/ssl/corp/ca-bundle.pem:/etc/ssl/corp-ca.pem:ro
    environment: *corp-ca-env
  worker-scan:
    volumes:
      - /etc/ssl/corp/ca-bundle.pem:/etc/ssl/corp-ca.pem:ro
    environment: *corp-ca-env
  worker-build:
    volumes:
      - /etc/ssl/corp/ca-bundle.pem:/etc/ssl/corp-ca.pem:ro
    environment: *corp-ca-env
  worker-default:
    volumes:
      - /etc/ssl/corp/ca-bundle.pem:/etc/ssl/corp-ca.pem:ro
    environment: *corp-ca-env
  beat:
    volumes:
      - /etc/ssl/corp/ca-bundle.pem:/etc/ssl/corp-ca.pem:ro
    environment: *corp-ca-env
```

Compose reads `docker-compose.override.yml` automatically, so upgrades that
replace `docker-compose.yml` leave your settings alone, and it adds these
variables to each service's own environment rather than replacing it. If you
run the BomLens engine (the default under compose), add the same entries for
`worker-engine`. They reach the worker process itself, not the containers it
starts for the scans; see the paragraph on the engine's containers under
"With Helm" below.

Then apply the file by creating every container again. Named volumes are kept, and
`stop` lets a scan in progress finish first. A plain `docker-compose up -d` is
not enough: docker-compose 1.29 sees the override as a change to services it
does not name, such as postgres, and on Docker Engine 26 or later it cannot
recreate a container (`KeyError: 'ContainerConfig'`).

<!-- docs-uat: id=private-ca-apply kind=shell ctx=host tier=manual waiver=run-by-upgrade-uat-in-scripts-ci-backup-restore-smoke -->
```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

### With Helm

Create the Secret yourself, then let the chart mount it and set the variables:

<!-- docs-uat: id=private-ca-helm-secret kind=shell ctx=kind tier=manual waiver=needs-a-cluster-and-the-organisation-ca -->
```bash
kubectl -n trustedoss create secret generic corp-ca --from-file=ca-bundle.pem=/etc/ssl/corp/ca-bundle.pem
```

```yaml
env:
  extraVolumes:
    - name: corp-ca
      secret:
        secretName: corp-ca
  extraVolumeMounts:
    - name: corp-ca
      mountPath: /etc/ssl/corp-ca.pem
      subPath: ca-bundle.pem
      readOnly: true
  extraEnv:
    SSL_CERT_FILE: /etc/ssl/corp-ca.pem
    NODE_EXTRA_CA_CERTS: /etc/ssl/corp-ca.pem
    REQUESTS_CA_BUNDLE: /etc/ssl/corp-ca.pem
    GIT_SSL_CAINFO: /etc/ssl/corp-ca.pem
```

`subPath` is what makes the certificate a file rather than a directory over
that path, and without it the variables above name something that is not
there. The mount goes to the backend, the scheduler and the workers
(`worker-default`, `worker-scan` and, by default, `worker-engine`), and not
to the frontend or Redis, which make no outbound calls.

`worker-build`, which runs the package managers of in-process scans, gets none
of the `env.*` values. Give it the certificate under its own keys, with the
same names:

```yaml
worker:
  build:
    extraVolumes:
      - name: corp-ca
        secret:
          secretName: corp-ca
    extraVolumeMounts:
      - name: corp-ca
        mountPath: /etc/ssl/corp-ca.pem
        subPath: ca-bundle.pem
        readOnly: true
    extraEnv:
      SSL_CERT_FILE: /etc/ssl/corp-ca.pem
      NODE_EXTRA_CA_CERTS: /etc/ssl/corp-ca.pem
      REQUESTS_CA_BUNDLE: /etc/ssl/corp-ca.pem
      GIT_SSL_CAINFO: /etc/ssl/corp-ca.pem
```

The engine's own containers are a separate case. The engine worker passes a Job
only the proxy variables, `GOPROXY`, `GOSUMDB`, the
[package registry addresses](./scan-engine.md#engine-registries) and the BomLens build settings,
and mounts only the scan workspace and the Trivy database into it. The
certificate file and the variables above are therefore not handed to the Jobs.
A registry or package source behind a private authority needs the authority
in the engine image's own trust store, which BomLens Portal does not change.

The same bundle rule applies: your authority and the public roots in one file,
for the reason in the next section.

The limit of the engine's containers holds under Docker Compose as well. The
engine worker starts a container for each scan stage and hands it only the proxy
variables, `GOPROXY`, `GOSUMDB`, the package registry addresses and the BomLens
build settings, with the scan
workspace and the Trivy database mounted. The override above does not reach those
containers, so a package source or registry behind a private authority needs the
authority in the engine image's own trust store, which BomLens Portal does not
change. Scans with `SCAN_ENGINE=inprocess` run in `worker-scan` and `worker-build`,
which the override does cover.

## Pointing the tools at it

The `environment` entries in the override above do this. Keep them there
with written-out values, not in `.env` or the shell: `docker-compose.yml`
does not pass these names on. The docker-compose 1.29.2 release binary sets
`SSL_CERT_FILE` in its own environment to a temporary path that changes on
every run, so a compose file that took the name from there would hand the
containers a file that does not exist and recreate them on every `up`.

Four names for one file, because the tools disagree. Setting all four is the
short answer; the table says which one each of them needs, for when only part
of the pipeline is failing.

| Variable | Read by | Effect |
|---|---|---|
| `SSL_CERT_FILE` | Trivy, cosign, govulncheck, and the portal's own HTTPS calls | **Adds** for the Go tools, which keep reading the system directory. **Replaces** for the portal itself. |
| `SSL_CERT_DIR` | The same set | A directory of hashed certificates, an alternative to the file. |
| `NODE_EXTRA_CA_CERTS` | cdxgen | Adds. The built-in roots stay. |
| `REQUESTS_CA_BUNDLE` | scancode, scanoss | Adds for those two. The portal's own calls **ignore** it. |
| `GIT_SSL_CAINFO` | `git clone` | Adds. git reads neither `SSL_CERT_FILE` nor `CURL_CA_BUNDLE`. |
| `GIT_SSL_CAPATH` | `git clone` | The directory form of the above. |

Two of those rows are worth reading twice.

**`SSL_CERT_FILE` replaces the trust set for the portal's own connections.**
The vulnerability feeds, license lookups, Slack and Teams notifications, the
GitHub and GitLab calls and the ticket webhook all go out through one HTTP
client, and that client builds its trust from this file alone. Point it at a
file holding only your authority and every public endpoint becomes
unverifiable, while Trivy and cdxgen keep working because they still consult
the system store. The result reads as a feed outage rather than a certificate
problem. Concatenating the public roots into the same file, as above, avoids
it.

**`git clone` reads only its own two variables.** If cloning is the step that
fails and everything else works, `GIT_SSL_CAINFO` is the one that was missing.

## Going out through a proxy {#outbound-proxy}

Proxy settings do not go in `.env`; `docker-compose.yml` does not pass them
from there. Put them in the `proxies` block of the Docker client's
configuration, `~/.docker/config.json`, for the user that runs
`docker-compose`:

```json
{
  "proxies": {
    "default": {
      "httpProxy": "http://proxy.corp.example:3128",
      "httpsProxy": "http://proxy.corp.example:3128",
      "noProxy": "localhost,127.0.0.1,backend,frontend,postgres,redis,docker-socket-proxy,.corp.example"
    }
  }
}
```

Compose injects these into every container it creates, as `HTTP_PROXY`,
`HTTPS_PROXY` and `NO_PROXY` and as their lower-case forms. Both cases matter,
because the tools do not agree on which one they read. `git clone` goes
through libcurl, which ignores upper-case `HTTP_PROXY` and reads only
`http_proxy`. Python, which means the portal's own calls, scancode and
scanoss, prefers lower case. Trivy, cosign and the other Go tools prefer upper
case. Changing this file does not change existing containers, so create them
again with the three commands in [Putting the certificate in](#putting-the-certificate-in);
`--force-recreate` fails the same way a plain `up -d` does.

If you would rather keep the proxy with the deployment, set the same six
names with explicit values in `docker-compose.override.yml`:

```yaml
# docker-compose.override.yml
x-proxy-env: &proxy-env
  HTTP_PROXY: http://proxy.corp.example:3128
  HTTPS_PROXY: http://proxy.corp.example:3128
  NO_PROXY: localhost,127.0.0.1,backend,frontend,postgres,redis,docker-socket-proxy,.corp.example
  http_proxy: http://proxy.corp.example:3128
  https_proxy: http://proxy.corp.example:3128
  no_proxy: localhost,127.0.0.1,backend,frontend,postgres,redis,docker-socket-proxy,.corp.example

services:
  backend:
    environment: *proxy-env
  worker-scan:
    environment: *proxy-env
  worker-build:
    environment: *proxy-env
  worker-default:
    environment: *proxy-env
  worker-engine:
    environment: *proxy-env
  beat:
    environment: *proxy-env
```

Compose adds these to each service's own environment rather than replacing
it. If you already have an override file from the certificate step, put the
`x-proxy-env` block in the same file and give each service both sets with
`environment: {<<: [*corp-ca-env, *proxy-env]}`.

`NO_PROXY` keeps the stack's own traffic off the proxy. The service names in
the example are the containers that talk to each other; `docker-socket-proxy`
matters only while the BomLens engine is on. Add your internal Git host,
registry and package mirrors (a leading dot covers a whole domain) when the
proxy cannot reach them.

A proxy that re-signs TLS also needs its certificate authority, which is the
rest of this page. With Helm, set the same six names under `env.extraEnv`, and
under `worker.build.extraEnv` for the package managers of in-process scans.

## Checking it worked

The API, each worker (including `worker-engine`) and beat state their own trust set at boot, and name
themselves. Every line this page is about carries the prefix `tls_trust`,
which is what to filter on. A worker's own output is mostly scan progress, so
the line is there and unfindable without it:

<!-- docs-uat: id=private-ca-check-trust kind=shell ctx=host tier=manual waiver=output-depends-on-the-organisation-ca -->
```bash
docker-compose logs backend worker-scan worker-default worker-engine beat | grep tls_trust
```

```
tls_trust.outbound  process=api     authorities=140 bundled_authorities=120 source=SSL_CERT_FILE path=/etc/ssl/corp-ca.pem
tls_trust.outbound  process=worker  authorities=140 bundled_authorities=120 source=SSL_CERT_FILE path=/etc/ssl/corp-ca.pem
tls_trust.outbound  process=worker  authorities=140 bundled_authorities=120 source=SSL_CERT_FILE path=/etc/ssl/corp-ca.pem
tls_trust.outbound  process=beat    authorities=140 bundled_authorities=120 source=SSL_CERT_FILE path=/etc/ssl/corp-ca.pem
```

`worker-build` writes no such line. Check its variables with
`docker-compose exec worker-build env`.

Look for all of them, one `process=worker` line from each worker (`worker-scan`, `worker-default` and `worker-engine`). Compose
gives each service its own environment, so a certificate configured for one
and missed on another is an ordinary mistake, and the workers are the ones
that matter most: the scanners reach the network from there. A
`process=worker` line that still reads `source=bundled` means that worker
never got the setting.

`authorities` is how many certificate authorities the portal's own HTTPS calls
will accept and `bundled_authorities` is how many it ships with. A number
larger than the bundled one means your authority was added to the public roots,
which is what you want in most deployments.

If the file replaced them instead, a warning follows:

```
tls_trust.public_roots_dropped  authorities=1 bundled_authorities=120 ...
```

That is the mistake described above. Concatenate the public roots into your
bundle, or ignore the warning if trusting only your own authority is
deliberate, which it is on a network that reaches nothing else.

When `SSL_CERT_DIR` is used instead of a file, `authorities` reads `null`. A
trust store built from a directory loads certificates as it needs them, so
there is no count to give, and printing zero would be worse than printing
nothing.

## Known limits

Container image pulls performed by the Docker daemon are outside the portal's
configuration. If a container scan fails to pull an image from an internal
registry behind a private authority, the certificate has to be installed for
the daemon on that host; nothing in the portal's environment reaches it.

