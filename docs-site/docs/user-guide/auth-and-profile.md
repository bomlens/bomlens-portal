---
id: auth-and-profile
title: Authentication & profile
description: Sign in with email + password or OAuth, recover lost passwords, and manage connected identities on the /profile page.
sidebar_label: Auth & profile
---

# Authentication & profile

<!-- docs-uat: id=auth-login kind=ui harness=login(dev@demo.trustedoss.dev,DemoTest2026!) tier=nightly -->
BomLens Portal supports three interactive sign-in methods, **email + password**, **OAuth** (GitHub or Google) and, where your company connects its own identity provider, **SSO** (the **Sign in with SSO** button), plus a self-service password-recovery flow. This page walks through each path and covers identity management on the `/profile` page.

:::note Audience
Any signed-in user. No special role required to manage your own identities. The OAuth buttons appear only when the operator has configured the relevant `*_CLIENT_ID` / `*_CLIENT_SECRET` environment variables.
:::

## Sign in with email + password

1. Open `/login`.
2. Enter your email and password.
3. Submit.

![Login page with email and password fields, the password reset link and the sign-up link](/img/screenshots/user-auth-login.png)

**What happens server-side**

- The password is hashed with **bcrypt cost 12** at registration; the login compares the candidate against the stored hash in constant time.
- Public registration is rate-limited to **5 attempts per minute per IP** because each request performs a bcrypt hash. Excess requests return HTTP 429 with a `Retry-After` header.
- A successful login returns a JWT **access token (30 min)** and a refresh token (**7 days**, rotated on every use, with reuse-detection that revokes the entire chain).
- Refresh tokens live in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. They are never visible to JavaScript.
- The login endpoint is rate-limited to **5 attempts per minute per IP**. Excess requests return HTTP 429 with a `Retry-After` header.
- Failed attempts are also counted **per email address**, so guessing spread across many source addresses is slowed too. After a few failures that address is refused for a short while, and each successive refusal lasts longer. The reply says how long to wait and is identical whether or not the address belongs to an account.

If you see *"Invalid email or password"*, check the email is correct and try once more — the message is intentionally generic so an attacker cannot enumerate accounts.

### If you are told to wait

An address is refused after several wrong passwords, and the count is not only yours: anyone who knows your email can supply failures for it. Three things get you back in.

- **Waiting.** A refusal always ends on its own, and re-opening one costs a fresh run of failures rather than a single attempt, so somebody would have to keep guessing to keep you out.
- **Resetting your password.** This clears the count immediately, and it is the way back that does not depend on whoever is guessing stopping, because it needs your inbox rather than your password. Use the most recent reset email: requesting a new one invalidates the previous link, so an older message in your inbox may no longer work.
- **Asking an administrator.** A super admin can clear the count for you, which is the answer when you have lost access to the inbox as well.

## Forgot your password

1. From `/login`, click **Forgot your password?** to open `/forgot-password`.
2. Enter the email associated with your account.
3. Submit. The portal gives every request the same answer, whether or not an account exists for that email.
4. Check your inbox. If an account exists, a message with the subject **"BomLens Portal - Reset your password"** arrives within ~30 seconds.

The reset link is **valid for 1 hour and can be used once**. After expiry or first use, the token is revoked. A new link replaces the earlier one, and changing the password ends every link that is left. If no email arrives, check your spam folder and ask again after five minutes, the default interval between two emails to one address.

![Forgot password page — email input with anti-enumeration submit](/img/screenshots/user-auth-forgot.png)

## Reset your password

The link in the email opens `/reset-password#token=<token>`. The browser does not send the part after `#` to the server, and the page removes it from the address bar once it has read it.

If the page says it was opened without the token, the mail program may have cut the address at the `#`, or the page was reloaded. Copy the whole address from the email and paste it into the address bar, or request a new link.

1. Enter the new password (at least 8 characters, must not match the list of commonly used passwords).
2. Confirm it in the second field.
3. Submit.

On success you are redirected to `/login`. The new password is bcrypt-hashed and the reset token is consumed. Every other session ends: refresh tokens are revoked, access tokens issued before the change are refused on their next request rather than being allowed to run out their remaining lifetime, and a sign-in or token renewal running alongside the reset cannot leave a session behind it. Somebody who resets because they think a credential leaked does not have to wait for the stolen session to expire. An open scan progress screen closes within 30 seconds, and if your administrator has turned the permission cache on, a request can still be answered for up to that cache's lifetime, five minutes at most.

API keys are not affected. They are a separate credential with their own lifecycle, so a build that authenticates with one keeps working. If you are resetting because of a suspected compromise, review your keys on the Integrations page as well.

If the token has expired or has already been used, the page renders an error with a link back to `/forgot-password` to request a fresh one.

## Two-factor sign-in {#two-step-sign-in}

A password can be guessed, reused, or phished. Turning on a second factor means
a sign-in also needs a six-digit code from an app on your phone, which changes
every 30 seconds and never travels over email.

This is off until you turn it on, and you turn it on for yourself.

### Turn it on

1. Open `/profile` and find **Two-factor sign-in**.
2. Click **Set up two-factor sign-in**, then enter your current password. You are asked again
   even though you are signed in: what setting this up hands out keeps working
   after a password change, so an open browser tab is not enough on its own.
3. The portal shows the setup key as text. It shows no QR code.
4. Type the key into an authenticator app (choose the manual or "enter a setup key" option).
5. Enter the six digits the app shows, and submit.

The step between showing the secret and asking for a code is not ceremony.
Nothing is switched on until a code proves the app really has the secret, so
closing the tab halfway leaves you signed in exactly as before.

Turning it on protects the sign-ins that come after it. It does not end
sessions that are already open, and it is not the thing to reach for if you
think somebody else is signed in as you: reset your password, which ends every
other session. An administrator can also sign you out everywhere.

When it succeeds the portal shows **ten recovery codes**. This is the only time
they are readable: they are stored as hashes, so nobody, including an
administrator, can show them to you again. Save them somewhere that is not the
phone holding the authenticator.

### Sign in from then on

1. Enter your email and password as before.
2. The page then asks for the code. Enter the six digits.

You have five minutes between the two steps. If you take longer, or if a code
you are sure of is refused, choose **Start sign-in over** and begin again:
nothing was signed in yet, so nothing is lost.

Each code works once. A code you have already used is refused even inside the
30 seconds it is still displayed, which is what stops somebody who watched you
type it from following you in.

### If you lose the authenticator

Use a recovery code where the six digits are asked for. Each one works once and
then it is gone, so ten of them is ten sign-ins, not ten attempts.

Once you are back in, `/profile` will issue a fresh set. It asks for your
password or a code from the app first, for the same reason setting it up does.
Issuing a set cancels every code from the old one, so the list you printed
before is no longer worth anything to whoever finds it.

You are notified in the portal whenever a factor is set up on your account or
new recovery codes are issued. If a notice arrives that you did not cause,
change your password and tell your administrator: somebody else is signed in
as you.

If you have neither the app nor a code, a super admin can clear the second
factor from your account, and you are told when that happens.

### What is not covered

- **API keys keep working.** A key is already something you hold rather than
  something you know, and a build that stops for a code on your phone is a
  build that never finishes. Treat a key as equivalent to a password and
  revoke it the way you would change one.
- **OAuth still asks.** Signing in with GitHub or Google proves the provider
  account, not the second factor, so the portal asks for the code after the
  provider hands you back.

## Sign in with OAuth

If GitHub or Google is configured, the `/login` page shows the corresponding buttons below the email field.

1. Click **Sign in with GitHub** or **Sign in with Google**.
2. Approve the access request on the provider's consent screen.
3. You are redirected back to the portal and signed in.

Finish in the browser you started in, within five minutes. A return address opened in another browser, or a second time, sends you back to `/login` to start again. Several tabs can sign in at once.

**First-time OAuth sign-in** auto-creates an account from the provider's verified email. A personal team is provisioned automatically, named `Personal team (<first characters of your id>)`.

If you have turned on two-factor sign-in, the portal asks for the code after the provider redirects you back, before anything is signed in. The right code opens the page you were going to.

**Subsequent sign-ins** look up the existing identity by `(provider, provider_user_id)`. Once an identity is linked, the provider's `email` is not looked at again; only the identity id is. The first time a provider identity is seen, the portal links it to the existing account with the same email, but only when the provider says it verified that address. That limit prevents takeover through an address the provider never confirmed.

Errors are surfaced as i18n-mapped messages. The seven messages cover: sign-in cancelled at the provider, an invalid or expired sign-in session (state), a failure to complete sign-in, a disabled account, no organization configured, missing callback parameters, and an unknown error.

## Sign in with SSO {#sign-in-with-sso}

If your company connected its identity provider, `/login` shows **Sign in with SSO**. Choose it and sign in at your provider. With `AUTH_AUTO_REGISTER` off (the default), a person who has no portal account yet is refused with the message "We couldn't complete the sign-in with the provider. Try again." It does not say that no account exists. Ask your administrator to add you, giving the email you sign in with. With it on, the first sign-in creates the account.

## Manage connected accounts on `/profile`

The `/profile` page has a **Connected accounts** section that lists the OAuth identities currently attached to your account:

- **GitHub** — present if you have ever signed in with GitHub.
- **Google** — present if you have ever signed in with Google.

![Profile page — header, identity card, and Connected Accounts panel](/img/screenshots/user-profile-mounted.png)

The Connected Accounts panel highlights every external identity currently linked to your portal account:

![Profile — Connected Accounts panel showing the linked GitHub identity](/img/screenshots/user-profile-connected-accounts.png)

Password sign-in is not displayed as a row in the Connected Accounts list in this release - it is implicit when your account was registered with email + password (or when you completed a password reset). An account created by a provider sign-in starts without a password. To set one, sign out and use [**Forgot your password?**](#forgot-your-password) with the account's email address. The portal has to be able to send mail for this. An administrator cannot send a reset link to such an account.

Each Connected Accounts row has an **Unlink** button. Before you unlink:

- From 0.31.1, if unlinking would leave you with **no sign-in method** (you have no password, and no other connected account whose provider is switched on for this portal), the request returns HTTP 409 and the UI shows an alert: *"This is your only way to sign in. Set a password before unlinking."* Set a password with **Forgot your password?** before you unlink your last external identity. An account created by signing in with GitHub or Google has no password you know.
- The fallback path is **Forgot your password?** - request a reset link, set a password, then return to `/profile` and unlink.

Linking a new provider is symmetric: sign out, sign in with the new provider, and the new identity attaches automatically because the verified email matches the existing account.

## Verify it worked

<!-- docs-uat: id=auth-header-profile-visible kind=ui harness=headerProfileVisible tier=nightly -->
- After password sign-in, the global bar shows your initials and the team you are acting as.

### Switching teams

If you belong to more than one team, the team name in the global bar is a menu. Picking a different team changes which team new projects are created under, and the choice survives a reload.

It does **not** filter what any screen shows. The Dashboard and the project list stay scoped to everything your memberships reach, whichever team is selected — a control that quietly narrowed a page would be easy to leave switched on by accident and hard to notice. Use a screen's own filters to narrow it.

If you belong to exactly one team the name is shown as a plain label, and if you belong to none — the seeded super admin, for instance — nothing is shown.
<!-- docs-uat: id=auth-oauth-provider-listed kind=manual tier=manual -->
- After OAuth sign-in, `/profile` lists the provider you used.
<!-- docs-uat: id=auth-unlink-disables-last kind=ui harness=profileUnlinkGithub tier=nightly -->
- After unlinking, the row disappears and the **Unlink** button on the remaining row is disabled if it would leave you stranded.

## Licenses and notices on `/about`

**About** in the sidebar shows what this deployment is and the license notices it
ships with. It needs no admin role — a license notice is something every user of
a deployment is entitled to read.

The page reports the product name, the running version, the SPDX license id, the
copyright holder, and a link to the published source. Below that, three tabs
carry the notice files verbatim:

| Tab | File | What it covers |
|---|---|---|
| License | `LICENSE` | The license BomLens Portal itself is distributed under (Apache-2.0). |
| Notice | `NOTICE` | BomLens Portal's own copyright notice, required by Apache-2.0 section 4(d). |
| Third-party notices | `THIRD_PARTY_NOTICES.md` | Attribution for third-party material vendored into the source tree, and for the tools bundled in the container images. |

The same three files ship at `/licenses/` inside every container image and inside
the Helm chart, so an operator with shell access can read them without the UI.
They are in the product as well because BomLens Portal is self-hosted and supports
air-gapped installs, where following a link to GitHub is not an option.

If a tab reports the file as missing from the installation, the image was built
without it — check the release artifacts rather than the portal.

## See also

- [Notifications](./notifications.md) — how the portal reaches you about events on your projects.
- [Integrations](./integrations.md) — API keys for non-interactive clients.
- [Users & teams](../admin-guide/users-and-teams.md) — admin view of the same identities.
- [Components & licenses](./components-and-licenses.md): the licenses of the code you scan, as opposed to BomLens Portal's own.
