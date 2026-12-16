# Security Policy

## Threat Model

Understanding what `cfsso` protects against—and what it does not:

- **Protected:**
  - Long-lived Cloudflare credentials at rest on disk: the seed token is stored only in
    `~/.config/cfsso/seed.age`, encrypted to your YubiKey PIV identity(ies) with `age`.
  - Unattended token minting: with `--touch-policy always`, local software cannot mint a new
    session token without physical presence (YubiKey touch).
  - Blast radius of daily CLI / agent sessions: session tokens are scoped to the role's
    permissions and expire automatically on Cloudflare's side.

- **Not protected:**
  - **Active session tokens:** While a session is live, any process running as your user can read
    that session token from the Keychain / token store. That is intentional (so CLI tools and
    agents can run without a YubiKey touch) and why the default `deploy` role is kept narrow.
  - **Seed token scope:** Cloudflare's "Create Additional Tokens" template (`User -> API Tokens ->
    Edit`) can mint tokens with any permission your Cloudflare user has. A compromised local
    account that intercepts `cfsso login` while you unlock the YubiKey could capture the seed
    token.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities. Instead, use GitHub's
private vulnerability reporting (Security -> Advisories -> Report a vulnerability) or contact the
maintainer directly.
