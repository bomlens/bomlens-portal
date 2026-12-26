---
title: Rotating the encryption key
description: Replace the key that encrypts stored credentials without losing access to them, in the order that keeps every secret readable.
sidebar_label: Encryption key rotation
---

# Rotating the encryption key

`GITHUB_APP_ENCRYPTION_KEY` encrypts every secret this deployment stores at
rest. The name is narrower than the job: it covers GitHub App private keys and
webhook secrets, per-project git credentials, private registry passwords, and
project webhook secrets.

The variable takes a comma-separated list. The **first** key encrypts; **every**
key can decrypt. That is what makes a rotation possible without re-entering any secret, and
it is also what makes it possible to lose data by removing a key one step too
early.

## The one thing that cannot be undone

Removing a key while rows are still encrypted under it makes those rows
permanently unreadable. There is no recovery path that does not involve
finding the key again.

Nothing looks wrong when it happens. The application starts, every row is
present, and the failure arrives later as a webhook that stops being accepted
or a registry that stops authenticating.

So the sequence below ends with a check, and the check is not optional.

## The sequence

### 1. Add the new key in front

<!-- docs-uat: id=key-rotation-generate kind=shell ctx=host tier=manual waiver=prints-a-key-that-must-not-be-recorded -->
```bash
# Generate one, with the Python of the backend container
docker-compose exec -T backend python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Put it first, keep the current one:

```
GITHUB_APP_ENCRYPTION_KEY=<new-key>,<current-key>
```

Recreate the containers so they read the new `.env`. A plain `docker-compose up -d` can stop halfway with `KeyError: 'ContainerConfig'` on docker-compose 1.29 with Docker Engine 26 or later, so stop and remove first (see [the upgrade guide](../installation/upgrade.md#keyerror-containerconfig)). The portal is unavailable from `stop` until `up -d` finishes, and `stop` waits for running scans, up to 70 minutes, so do this when no scan is running:

<!-- docs-uat: id=key-rotation-recreate kind=manual tier=manual -->
```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

`docker-compose restart` is not enough. It starts the same containers with the
environment they were created with, so they keep the old key list. Only
creating them again applies a changed `.env`. Without `-f`, the commands also
read `docker-compose.override.yml` when you have one. Never add `-v` to `rm`.

Then check, in every container that reads the key, that it loaded all the keys
you listed:

<!-- docs-uat: id=key-rotation-check-keys kind=manual tier=manual -->
```bash
for s in backend beat worker-scan worker-default worker-security-check worker-engine; do
  echo "== $s"
  docker-compose exec -T "$s" env MODE=count python -m scripts.reencrypt_secrets | grep '^keys configured'
done
```

Each line must show the number of keys you listed (2 here: `keys configured: 2`).
A different number means that container did not get the new value: do not go
on, and do not remove anything. At this point the same command also reports
rows still on the older key and exits non-zero. That is expected before step 2.

**On Helm.** Put the comma-separated list in `env.secret.githubAppEncryptionKey`
in your values file (`--set` splits at the comma, so use a file), or in the
`GITHUB_APP_ENCRYPTION_KEY` entry of your existing Secret, then run
`helm upgrade`. A changed Secret does not restart pods, so restart them:

<!-- docs-uat: id=key-rotation-helm-restart kind=manual tier=manual -->
```bash
kubectl -n trustedoss rollout restart deployment \
  -l 'app.kubernetes.io/component in (backend,beat,worker-scan,worker-default,worker-security-check,worker-engine)'
```

Run the check and the re-encryption in the same way, for example
`kubectl -n trustedoss exec deploy/bomlens-portal-backend -- env MODE=count python -m scripts.reencrypt_secrets`.
The name assumes `fullnameOverride=bomlens-portal`; without it, it is
`<release>-trustedoss-backend`.

From this moment every new write uses the new key and both keys can read, so
nothing breaks and no secret needs re-entering.

### 2. Re-encrypt what is already stored

<!-- docs-uat: id=key-rotation-rewrite kind=manual tier=manual -->
```bash
docker-compose -f docker-compose.yml exec backend \
  env MODE=rewrite python -m scripts.reencrypt_secrets
```

Safe to interrupt and safe to repeat. Rows already on the newest key are
skipped, so a second run continues rather than starting over.

A row that somebody changed while the pass was running is reported as "changed
under us" and left alone. That is correct: an application write already used
the newest key, and rewriting it from the value read earlier would put back
the secret they replaced.

### 3. Confirm nothing is left

<!-- docs-uat: id=key-rotation-count kind=manual tier=manual -->
```bash
docker-compose -f docker-compose.yml exec backend \
  env MODE=count python -m scripts.reencrypt_secrets
```

This must say `Nothing is on an older key` before you go on. It exits non-zero
otherwise, so it can gate a script.

The same count appears in the backend's boot log as `key_rotation.stale_at_boot`
whenever more than one key is configured. The person who runs the re-encryption
and the person who edits the environment are often not the same person, and the
command's output was only ever on the first one's terminal.

If you sign SBOMs with a cosign key, `COSIGN_KEY_PASSWORD_ENCRYPTED` in `.env` is
encrypted under the same key, and the count does not see it. While both keys are
loaded, print it again under the new key. If you skip this, SBOM signing can no
longer read the password after step 4. If the variable is empty in `.env`, there
is nothing to convert and the command fails with `SecretDecryptionError`:

<!-- docs-uat: id=key-rotation-cosign-password kind=manual tier=manual -->
```bash
docker-compose exec -T backend python -c "import os; from core.crypto import decrypt_secret, encrypt_secret; print(encrypt_secret(decrypt_secret(os.environ['COSIGN_KEY_PASSWORD_ENCRYPTED'])))"
```

Put the output in `.env` as the new `COSIGN_KEY_PASSWORD_ENCRYPTED` before step 4.

### 4. Remove the old key

```
GITHUB_APP_ENCRYPTION_KEY=<new-key>
```

Recreate the containers the same way (`docker-compose stop`, `docker-compose rm -f`,
`docker-compose up -d`, not `restart`; on Helm, `helm upgrade` and the restart above),
then run the check loop again. Every line must show `keys configured: 1`, and the
count must report `Nothing is on an older key`. Removing the old key only takes effect, and only becomes risky, at
the moment the containers are recreated, so step 3 has to have passed before this one.

## How long to keep the old key

**As long as you keep backups taken before the rotation.**

A backup carries ciphertext written under whatever key was current when it was
taken. Restoring one brings that ciphertext back, and a key that is no longer
in the list cannot open it. If `BACKUP_RETENTION_DAYS` is 90, the old key is
needed for 90 days after the rotation, not until step 4 finishes.

Keeping it costs nothing: a key that is not first never encrypts anything.

`scripts/restore.sh` runs the count after a restore and says so if the restored
data needs a key this deployment no longer has. If the count itself could not
run, it says that instead, which tells you nothing about the data.

A deployment that has no key set and stores no encrypted value passes the count.
With no key set and values stored, the count fails and names
`GITHUB_APP_ENCRYPTION_KEY`.

## When a row cannot be opened at all

If either command reports rows that "could not be opened by any configured
key", a key that was in use has already been removed. Running the rewrite will
not help; the missing key has to go back into the list first.

The report names the column and the row id so you can tell what is affected.
Until the key comes back, those specific secrets are unreadable, and the
feature that uses them fails: webhook deliveries are refused, a private
registry pull fails to authenticate, a GitHub App cannot sign.

## Adding a new encrypted column

`apps/backend/core/encrypted_columns.py` lists every column holding ciphertext
and the key that opens it. Rotation walks that list, so a column missing from
it is a column rotation skips, and its rows stay on a key the operator is about
to remove.

A contract test fails if the list and the code disagree, or if a column changes
which key opens it without a migration that re-encrypts the existing rows.
