# Google Workspace sign-in (Radius Method fork)

This fork of [DocuSeal](https://github.com/docusealco/docuseal) adds optional Google OAuth single sign-on. It is off
unless both `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are set; without them the app behaves exactly like upstream.
It is also off in multitenant mode (`MULTITENANT=true`).

Source of this modified version: https://github.com/radiusmethod/docuseal (AGPLv3 Section 13).

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `GOOGLE_CLIENT_ID` | unset | Turns Google sign-in on together with the secret |
| `GOOGLE_CLIENT_SECRET` | unset | Turns Google sign-in on together with the client ID |
| `GOOGLE_ALLOWED_DOMAIN` | unset | Only accounts of this Google Workspace domain can sign in (e.g. `radiusmethod.com`). Also sent to Google as the `hd` hint, and turns on the Google-only initial setup below |
| `GOOGLE_AUTO_PROVISION` | `false` | `true` creates users for verified emails of `GOOGLE_ALLOWED_DOMAIN` that sign in without an invitation. Needs `GOOGLE_ALLOWED_DOMAIN` |
| `DISABLE_PASSWORD_LOGIN` | `false` | `true` hides the password form and rejects password sign-in, password reset and invitation password links. Ignored unless Google sign-in is on |

The client ID and secret are read when the app boots, so restart it after changing them.

## Google Cloud setup

1. In Google Cloud Console, create an OAuth client of type **Web application** (APIs & Services → Credentials).
2. Add the authorized redirect URI `https://<docuseal-host>/auth/google_oauth2/callback`.
3. For a Workspace-only app, set the OAuth consent screen's user type to **Internal**.

## How sign-in decides

1. The Google email must be present and verified (`email_verified` is `true` or `"true"`); otherwise sign-in is
   refused. Unverified emails are never matched to users.
2. With `GOOGLE_ALLOWED_DOMAIN`, the email's domain must equal it exactly (case-insensitive), and Google's `hd`
   (hosted domain) claim must equal it too. Requiring `hd` keeps out consumer Google accounts registered with a
   company email address.
3. A user whose email matches (case-insensitive) is signed in, unless the user or their account is archived, or the
   user is locked.
4. No matching user: refused, unless `GOOGLE_AUTO_PROVISION=true`, which creates the user in the existing account
   with the `viewer` role.
5. No users at all yet: see initial setup below.

**Two-factor authentication.** Signing in with Google skips DocuSeal's own OTP step, even for users with
`otp_required_for_login`. Google sign-in is treated as the identity check; enforce 2-Step Verification in the
Google Workspace admin console instead. Password sign-in still asks for the OTP.

**Roles.** The community edition does not enforce roles: every user of an account has full access to it, whatever
their role. Auto-provisioned users get the least-privileged named role (`viewer`), but in practice they can do what
an admin can, so turn on `GOOGLE_AUTO_PROVISION` only if you trust everyone in the domain with that.

## Initial setup

When no users exist yet and both Google sign-in and `GOOGLE_ALLOWED_DOMAIN` are configured, `/setup` shows only a
**Set up with Google** button and the public password setup form is closed. The first verified account of the
allowed domain to sign in becomes the admin; this does what the setup form does: creates the account (named after
the domain, UTC, English), the admin user, the app URL setting (`APP_URL`, or the URL the request came in on) and the
e-signature certificate. A database lock makes sure only one admin is created if two people sign in at once. The
timezone, language and company name can be changed in Settings afterwards.

Without `GOOGLE_ALLOWED_DOMAIN`, `/setup` keeps the upstream password form (otherwise any Google account could claim
the instance), and Google sign-in works for invited users once setup is done.
