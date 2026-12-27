# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
OAuth (GitHub + Google) authentication API — Phase 8 PR #23.

Endpoints under ``/auth/oauth``:
  - GET /auth/oauth/providers             (public — provider availability, M-15)
  - GET /auth/oauth/{provider}/authorize  (public — initiates the flow)
  - GET /auth/oauth/{provider}/callback   (public — provider posts back here)

All three endpoints are intentionally public per CLAUDE.md core rule #12:
the whole point of OAuth login is that the caller is anonymous, and the
/login page must know which sign-in buttons to render before any auth.

The ``authorize`` endpoint returns a 302 redirect to the provider's consent
page with a signed CSRF state JWT in the query string. The ``callback``
endpoint exchanges the provider's ``code`` for an access token, fetches the
user, then either reuses an existing OAuth identity, links it to an existing
User by email, or creates a brand-new User + personal Team. On success it
sets the refresh-token HttpOnly cookie and 302s the user back to either
``state.redirect_after`` or the configured default landing URL.

Failures (invalid state, provider rejection, inactive user) redirect to
``OAUTH_LOGIN_REDIRECT_FAILURE`` with ``?error=oauth_<reason>`` so the SPA
can render an actionable message.

Error envelope: where the response is JSON (e.g. unknown provider, the
provider is not configured), we use RFC 7807 ``application/problem+json``.
The 302 paths cannot use Problem Details by definition; the failure URL +
``?error=...`` query parameter is the SPA contract.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

import structlog
from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import (
    app_env,
    demo_read_only,
    oauth_login_redirect_default,
    oauth_login_redirect_failure,
    oauth_state_ttl_seconds,
    portal_public_base_url,
    refresh_token_expire_days,
)
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import OAUTH_AUTHORIZE_RATE_LIMIT, limiter
from core.security import TOKEN_TYPE_MFA_PENDING, create_mfa_pending_token
from schemas.oauth import OAuthProvidersResponse, OAuthProviderStatusOut
from services.auth_service import StaleCredential
from services.oauth_service import (
    NoOrganizationConfigured,
    OAuthAddressUnknown,
    OAuthCallbackFailed,
    OAuthError,
    OAuthInvalidState,
    OAuthProviderUnavailable,
    OAuthProviderUnknown,
    OAuthUserInactive,
    complete_oauth,
    initiate_oauth,
    oauth_provider_configured,
    safe_redirect_after,
)

router = APIRouter(prefix="/auth/oauth", tags=["auth"])
log = structlog.get_logger("oauth.api")

REFRESH_COOKIE_NAME = "refresh_token"
REFRESH_COOKIE_PATH = "/auth"

LOGIN_COOKIE_PREFIX = "oauth_login_"
# One cookie per sign-in, so several tabs can be on a provider's page at once.
# The oldest go when there are more, so that they never outgrow a header.
MAX_OPEN_LOGINS = 5


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _problem_for_oauth_error(request: Request, exc: OAuthError) -> Response:
    """Translate an OAuthError into an RFC 7807 response."""
    extensions: dict[str, Any] = dict(exc.extensions)
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
        **extensions,
    )


def _redirect_uri_for(request: Request, provider: str) -> str:
    """Compute the absolute redirect_uri for the provider callback.

    The provider compares it with the address registered there, so it is the
    portal's public address when that is known. The request says ``http``
    behind a proxy that ends TLS, and its Host header is the sender's choice,
    so only a development portal takes the address from there.

    Raises:
        OAuthAddressUnknown: no usable address is configured outside dev.
    """
    base = portal_public_base_url()
    if base is None:
        if app_env() != "dev":
            raise OAuthAddressUnknown(
                "Signing in through a provider needs the portal's public address. "
                "An administrator has to set DOMAIN or PORTAL_PUBLIC_URL."
            )
        return str(request.url_for("oauth_callback", provider=provider))
    return f"{base}{request.app.url_path_for('oauth_callback', provider=provider)}"


def _set_refresh_cookie(response: Response, *, refresh_token: str) -> None:
    """Attach the refresh cookie. Mirrors :mod:`api.v1.auth`."""
    is_prod = app_env() == "prod"
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=refresh_token_expire_days() * 24 * 3600,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=is_prod,
        samesite="lax",
    )


def _login_cookie_prefix() -> str:
    """``__Host-`` in production: a browser then takes the cookie only from
    this host over https, so a neighbouring host cannot put one there."""
    return ("__Host-" if app_env() == "prod" else "") + LOGIN_COOKIE_PREFIX


def _login_cookie_name(state: str) -> str:
    return _login_cookie_prefix() + hashlib.sha256(state.encode()).hexdigest()[:16]


def _delete_login_cookie(response: Response, name: str) -> None:
    response.delete_cookie(
        name, path="/", httponly=True, secure=app_env() == "prod", samesite="lax"
    )


#: Set on the one redirect of :func:`_start_at_public_address`.
MOVED_PARAM = "at_public_address"


def _start_at_public_address(
    request: Request, provider: str, redirect_after: str | None
) -> RedirectResponse | None:
    """Send a sign-in opened on another host name to the public address, once.

    The provider returns to the public address and the cookie stays with the
    host that set it, so a sign-in started elsewhere cannot finish. Ports are
    not compared, since cookies ignore them, nor is the scheme, which a proxy
    that ends TLS changes. A proxy that rewrites Host always looks like another
    host name, so a request that was already moved goes on from here.

    The target is built from the configuration alone; ``redirect_after`` is
    checked where it is used (``safe_redirect_after``).
    """
    base = portal_public_base_url()
    if base is None or MOVED_PARAM in request.query_params:
        return None
    if (request.url.hostname or "").lower() == (urlsplit(base).hostname or "").lower():
        return None
    query = {MOVED_PARAM: "1"}
    if redirect_after is not None:
        query["redirect_after"] = redirect_after
    path = request.app.url_path_for("oauth_authorize", provider=provider)
    log.info("oauth_authorize_moved_to_public_address", provider=provider)
    return RedirectResponse(
        f"{base}{path}?{urlencode(query)}",
        status_code=status.HTTP_302_FOUND,
        # The answer depends on the host name and the settings of the moment.
        headers={"Cache-Control": "no-store"},
    )


def _set_login_cookie(
    request: Request, response: Response, *, state: str, browser_secret: str
) -> None:
    """Leave the browser what the callback asks for. ``lax``, since the
    provider's redirect comes from another site."""
    opened = [name for name in request.cookies if name.startswith(_login_cookie_prefix())]
    for name in opened[: max(0, len(opened) - MAX_OPEN_LOGINS + 1)]:
        _delete_login_cookie(response, name)
    response.set_cookie(
        key=_login_cookie_name(state),
        value=browser_secret,
        max_age=oauth_state_ttl_seconds(),
        path="/",
        httponly=True,
        secure=app_env() == "prod",
        samesite="lax",
    )


def _front_end() -> tuple[str, str] | None:
    """The SPA's origin and the path the portal is served under there, or
    ``None`` when ``OAUTH_LOGIN_REDIRECT_DEFAULT`` is not an address."""
    parsed = urlsplit(oauth_login_redirect_default())
    if not parsed.scheme or not parsed.netloc:
        return None
    base = urlsplit(portal_public_base_url() or "")
    same = (base.scheme, base.netloc) == (parsed.scheme, parsed.netloc)
    return f"{parsed.scheme}://{parsed.netloc}", base.path if same else ""


def _is_under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith((f"{prefix}/", f"{prefix}?", f"{prefix}#"))


def _absolute_redirect(target: str | None) -> str:
    """Resolve a validated ``redirect_after`` against the SPA's own origin.

    ``safe_redirect_after`` returns either a path or an absolute URL on the
    configured front end, so the only work here is giving a path an origin.
    That origin has to be the SPA's, not this API's: a relative Location
    resolves against whoever sent it, and the dev profile runs the SPA on
    :5173 and the API on :8000.
    """
    default = oauth_login_redirect_default()
    if not target:
        return default
    if not target.startswith("/"):
        return target
    # Against the ORIGIN of the default, not the whole of it. The setting is
    # allowed to carry a path (the test profile points at
    # ``http://localhost:5173/dashboard``), and appending to that produced
    # ``/dashboard/dashboard``. A path target means "this path on the front
    # end", which is an origin plus a path, so the default's own path is not
    # part of the answer.
    front_end = _front_end()
    if front_end is None:
        return default
    # The path the portal itself is served under is: the front end names its
    # pages without it, unless it was built to know it.
    origin, prefix = front_end
    if _is_under(target, prefix):
        prefix = ""
    return f"{origin}{prefix}{target}"


def _page_named_by_front_end(target: str | None) -> str:
    """The page of a validated ``redirect_after`` as the SPA names it.

    A path is what the SPA itself sent, so it goes back unchanged. An address
    (an older caller's, or the configured default) becomes the path behind the
    front end's own. The result is checked again, since what is left of an
    address may read as another host.
    """
    page = target or oauth_login_redirect_default()
    if not page.startswith("/"):
        parts = urlsplit(page)
        page = urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))
        prefix = (_front_end() or ("", ""))[1]
        if prefix and _is_under(page, prefix):
            page = page[len(prefix) :]
            if not page.startswith("/"):
                page = f"/{page}"
    return safe_redirect_after(page) or "/"


def _code_screen_address(target: str | None, *, pending_token: str) -> str:
    """The sign-in page, which asks for the code and then opens ``target``.

    The SPA reads both names in ``LoginPage.tsx``; the two sides are held
    together by ``tests/fixtures/auth/provider_code_screen.json``.
    """
    page = quote(_page_named_by_front_end(target), safe="/")
    login = _absolute_redirect("/login") if _front_end() else "/login"
    return f"{login}?redirect_after={page}#mfa_token={quote(pending_token, safe='')}"


def _failure_redirect(reason: str) -> RedirectResponse:
    """Build a 302 to the configured failure URL with ``?error=<reason>``."""
    base = oauth_login_redirect_failure()
    sep = "&" if "?" in base else "?"
    target = f"{base}{sep}{urlencode({'error': reason})}"
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


# Stable Problem-Details ``type`` URI for the demo read-only short-circuit,
# mirroring ``DemoReadOnlyMiddleware`` so callers see a consistent envelope.
_DEMO_READ_ONLY_TYPE = "https://trustedoss.dev/problems/demo-read-only"


def _demo_read_only_blocked(request: Request, *, provider: str) -> Response:
    """Short-circuit an OAuth flow when ``DEMO_READ_ONLY`` is enabled.

    Security (security review finding, defense-in-depth): the OAuth ``authorize``
    and ``callback`` endpoints are GETs, so they sail past
    ``DemoReadOnlyMiddleware`` (which only gates unsafe methods). Yet a
    successful ``callback`` *writes* — it can create a brand-new User + personal
    Team or link/rotate an OAuth identity. In a read-only live demo that is a
    mutation, so we disable OAuth sign-in entirely here rather than relying on
    OAuth simply being unconfigured.

    The flag is read at call time (CLAUDE.md core rule #11) so a deploy can
    toggle it via env without a code change. We return an RFC 7807 403
    ``application/problem+json`` — both endpoints can render JSON (``authorize``
    has no redirect contract until it reaches the provider; ``callback`` only
    redirects on the success/provider-failure paths, and a demo block is
    neither).
    """
    log.warning("oauth_demo_read_only_blocked", provider=provider)
    return problem_response(
        status_code=403,
        title="Read-only demo",
        detail=(
            "OAuth sign-in is disabled in this read-only live demo. Sign in "
            "with the published demo credentials to explore the pre-seeded "
            "projects, scans, vulnerabilities, and reports."
        ),
        instance=request.url.path,
        type_=_DEMO_READ_ONLY_TYPE,
        demo_read_only=True,
    )


# ---------------------------------------------------------------------------
# GET /auth/oauth/providers  (PUBLIC)
# ---------------------------------------------------------------------------

# Closed provider set in stable wire order. Mirrors the ``Literal`` gate on
# the authorize/callback path parameters below — widen both together.
_PROVIDER_ORDER: tuple[Literal["github", "google", "oidc"], ...] = ("github", "google", "oidc")


@router.get(
    "/providers",
    response_model=OAuthProvidersResponse,
    summary="List OAuth provider availability (public)",
    name="oauth_providers",
)
async def list_providers() -> OAuthProvidersResponse:
    """
    Public — no authentication required (explicit exception to CLAUDE.md
    core rule #12: the consumer is the anonymous /login page, which must
    decide which OAuth sign-in buttons to render BEFORE any credential
    exists).

    Always lists every supported provider with a bare ``configured``
    boolean. ``configured`` is ``True`` only when both the client id AND
    client secret are set — the same condition under which
    ``/{provider}/authorize`` actually works (M-15: a half-configured or
    unconfigured provider previously surfaced as a rendered button that
    503'd on click).

    Security: the response carries booleans only — never client ids,
    secrets, or any other configuration detail.
    """
    return OAuthProvidersResponse(
        providers=[
            OAuthProviderStatusOut(
                provider=name,
                configured=oauth_provider_configured(name),
            )
            for name in _PROVIDER_ORDER
        ]
    )


# ---------------------------------------------------------------------------
# GET /auth/oauth/{provider}/authorize  (PUBLIC)
# ---------------------------------------------------------------------------


@router.get(
    "/{provider}/authorize",
    summary="Begin OAuth sign-in (public, rate limited)",
    name="oauth_authorize",
)
@limiter.limit(OAUTH_AUTHORIZE_RATE_LIMIT)
async def authorize(
    request: Request,
    provider: Literal["github", "google", "oidc"],
    redirect_after: str | None = None,
) -> Response:
    """
    Public — no authentication required.

    302 → provider's authorize URL with a signed state, or first to this
    route on the portal's public address when it was opened on another host
    name (:func:`_start_at_public_address`). Returns:
      - 503 + ``oauth_provider_disabled`` Problem Details when the
        provider's client id/secret is not configured.
      - 503 Problem Details when the portal's own address is unknown (see
        :func:`_redirect_uri_for`).
      - 503 + ``oauth_provider_unreachable`` Problem Details when the OIDC
        issuer's discovery document cannot be fetched or used.
      - 404 Problem Details when the provider name is unknown (FastAPI's
        Literal[] gate normally catches this; the explicit branch survives
        future enum widening).
      - 403 ``demo_read_only`` Problem Details when the deployment runs in
        read-only live-demo mode (OAuth sign-in is a write; see
        :func:`_demo_read_only_blocked`).
      - 429 when an IP exceeds ``OAUTH_AUTHORIZE_RATE_LIMIT``. Looser than
        the login limit on purpose: there is no credential to guess here, and
        an office behind one NAT address signs in together. The limit is a
        backstop; what actually bounds the cost of a cold discovery cache is
        the provider's own failure cache.
    """
    if demo_read_only():
        return _demo_read_only_blocked(request, provider=provider)

    moved = _start_at_public_address(request, provider, redirect_after)
    if moved is not None:
        return moved

    try:
        callback_uri = _redirect_uri_for(request, provider)
        # In a thread: the OIDC provider may first fetch its discovery document.
        url, state, browser_secret = await run_in_threadpool(
            initiate_oauth,
            provider=provider,
            redirect_uri=callback_uri,
            redirect_after=redirect_after,
        )
    except OAuthProviderUnknown as exc:
        return _problem_for_oauth_error(request, exc)
    except (OAuthProviderUnavailable, OAuthAddressUnknown) as exc:
        log.warning("oauth_authorize_unavailable", provider=provider, reason=exc.title)
        return _problem_for_oauth_error(request, exc)

    log.info("oauth_authorize", provider=provider)
    response = RedirectResponse(url, status_code=status.HTTP_302_FOUND)
    _set_login_cookie(request, response, state=state, browser_secret=browser_secret)
    return response


# ---------------------------------------------------------------------------
# GET /auth/oauth/{provider}/callback  (PUBLIC)
# ---------------------------------------------------------------------------


@router.get(
    "/{provider}/callback",
    summary="OAuth callback (public)",
    name="oauth_callback",
)
async def callback(
    request: Request,
    provider: Literal["github", "google", "oidc"],
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    session: AsyncSession = Depends(get_db),
) -> Response:
    """
    Public — the provider's redirect lands here after consent.

    Only the browser that opened ``authorize`` can finish: it holds a cookie
    the state is checked against, and the cookie is spent whatever the answer.
    """
    response = await _finish_sign_in(
        request, provider=provider, code=code, state=state, error=error, session=session
    )
    if state and _login_cookie_name(state) in request.cookies:
        _delete_login_cookie(response, _login_cookie_name(state))
    return response


async def _finish_sign_in(
    request: Request,
    *,
    provider: str,
    code: str | None,
    state: str | None,
    error: str | None,
    session: AsyncSession,
) -> Response:
    """
    The callback's answer.

    Success path: 302 → ``redirect_after`` (or configured default) with the
    refresh-token HttpOnly cookie attached. An account that owes a second
    factor goes to the sign-in page's code step instead, without the cookie.

    Failure path: 302 → configured failure URL with ``?error=<reason>``. The
    provider's own ``?error=access_denied`` (user clicked "Cancel") falls
    through here too — we forward a normalised ``error=oauth_denied``.

    Read-only demo: if ``DEMO_READ_ONLY`` is enabled we 403 BEFORE any token
    exchange or DB write (see :func:`_demo_read_only_blocked`), so the callback
    can never create/link a User or Team in the demo.
    """
    if demo_read_only():
        return _demo_read_only_blocked(request, provider=provider)

    if error == "redirect_uri_mismatch":
        # The person did not cancel: the address registered with the provider
        # is another one, and the operator needs the one that was sent.
        log.error(
            "oauth_callback_address_not_registered",
            provider=provider,
            portal_address=portal_public_base_url(),
            callback_path=request.url.path,
        )
        return _failure_redirect("oauth_failed")

    if error:
        # User clicked "Cancel" on the consent page or the provider
        # otherwise declined. We do NOT log the raw provider error code
        # at INFO because it can be attacker-influenced; WARNING with a
        # truncated copy is enough for forensic correlation.
        log.warning("oauth_callback_provider_denied", provider=provider, error=error[:64])
        return _failure_redirect("oauth_denied")

    if not code or not state:
        log.warning("oauth_callback_missing_params", provider=provider)
        return _failure_redirect("oauth_missing_params")

    try:
        callback_uri = _redirect_uri_for(request, provider)
        user, _access_token, refresh_token, redirect_after = await complete_oauth(
            session,
            provider=provider,
            code=code,
            state=state,
            redirect_uri=callback_uri,
            browser_secret=request.cookies.get(_login_cookie_name(state)),
        )
    except OAuthInvalidState:
        log.warning("oauth_callback_invalid_state", provider=provider)
        return _failure_redirect("oauth_invalid_state")
    except OAuthProviderUnknown as exc:
        return _problem_for_oauth_error(request, exc)
    except (OAuthProviderUnavailable, OAuthAddressUnknown) as exc:
        return _problem_for_oauth_error(request, exc)
    except OAuthCallbackFailed:
        log.warning("oauth_callback_failed", provider=provider)
        return _failure_redirect("oauth_failed")
    except OAuthUserInactive:
        log.warning("oauth_callback_user_inactive", provider=provider)
        return _failure_redirect("oauth_user_inactive")
    except NoOrganizationConfigured:
        log.error("oauth_callback_no_organization", provider=provider)
        return _failure_redirect("oauth_no_organization")
    except StaleCredential:
        # The user's password was reset while this callback was completing, so
        # the reset's revocation sweep could not have covered the session this
        # would open. Sending them back to sign in again is cheap; leaving a
        # session the reset believes it ended is not.
        log.warning("oauth_callback_credential_changed", provider=provider)
        return _failure_redirect("oauth_failed")

    # Build the success redirect, falling back to the configured default
    # when the state carried nothing usable.
    #
    # This comment used to say the SPA vetted the value before it reached
    # the state JWT, while the SPA's own comment said the backend was the
    # source of truth. Neither did: `?redirect_after=https://evil.example`
    # travelled from a public GET into a signed state and out of here as a
    # 302, in the response that sets the refresh cookie. The check now lives
    # in `safe_redirect_after`, applied when the state is minted and again
    # when it is read, so this line receives either an in-app path or the
    # deployment's own front end.
    #
    # Absolute, always. A relative Location resolves against THIS origin, and
    # the dev profile serves the SPA on :5173 while the API answers on :8000,
    # so a path-only target landed OAuth sign-in on the API port. The SPA now
    # sends paths exclusively (it stopped forwarding query strings to the
    # provider), which turned that from a rare case into the normal one.
    target = _absolute_redirect(redirect_after)

    if refresh_token is None:
        # ``complete_oauth`` withheld the session because the account needs a
        # code. Branching on what it returned rather than re-reading
        # ``user.mfa_enabled``: two places deciding the same thing is two
        # places that can disagree, and the one that mints the session is the
        # one that gets to decide.
        #
        # No cookie. Setting one here and then sending the browser to a code
        # screen would leave a complete session behind that screen: a client
        # that ignores the screen and calls /auth/refresh is signed in without
        # ever supplying a code, and the second factor becomes decoration.
        #
        # The pending token rides in the fragment rather than the query. Its
        # reader is the SPA, not this server, and a fragment is not sent to
        # servers at all -- so it stays out of Referer headers, proxy logs and
        # access logs. It lives five minutes and is spent on first use.
        pending = create_mfa_pending_token(
            subject=str(user.id), token_type=TOKEN_TYPE_MFA_PENDING
        )
        response = RedirectResponse(
            _code_screen_address(redirect_after, pending_token=pending),
            status_code=status.HTTP_302_FOUND,
        )
        log.info("oauth_callback_mfa_required", provider=provider, user_id=str(user.id))
        return response

    response = RedirectResponse(target, status_code=status.HTTP_302_FOUND)
    _set_refresh_cookie(response, refresh_token=refresh_token)
    log.info("oauth_callback_success", provider=provider, user_id=str(user.id))
    return response


__all__ = ["router"]
