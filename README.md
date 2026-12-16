# cfsso

Use a YubiKey to get short-lived Cloudflare API tokens for `cf` and `wrangler`.
Touch the key once at login, then run your usual commands until the session expires.

![Terminal showing cfsso login, cfsso login admin, and cfsso status with 12-hour deploy and 4-hour admin sessions](docs/terminal-demo.png)

## How it works

`cfsso login` uses your YubiKey to decrypt a long-lived **seed token**. Cloudflare
issues a new token with the selected role's permissions and expiry. The wrappers
pass that token to the CLI through `CLOUDFLARE_API_TOKEN`. Cloudflare enforces the expiry.

| Role | Lifetime | Permissions |
|---|---|---|
| `deploy` (default) | 12 hours | Workers, routes, KV, R2, logs and observability |
| `admin` | 4 hours | Everything in `deploy`, plus DNS, Access, WAF, zone settings and more |

See [roles.json](roles.json) for the exact permissions. To change them or the lifetimes,
copy it to `~/.config/cfsso/roles.json` and edit the copy.

![From YubiKey to Cloudflare API, macOS Keychain and CLI](docs/diagrams/session-flow.png)

**Security limits:** The seed can create tokens with any permission your Cloudflare
user has. Processes running as you can read active session tokens. See [SECURITY.md](SECURITY.md).

## Setup

You need a PIV-capable YubiKey, Python 3.9+ at `/usr/bin/python3`, and the Cloudflare
CLI or Wrangler. For hybrid encryption use `age` 1.4+ and `age-plugin-yubikey` 0.6+.
The steps below use macOS. [Linux support is experimental](#linux-experimental).

### 1. Install the wrappers

```sh
brew install age age-plugin-yubikey
git clone https://github.com/andriyze/cfsso.git
cd cfsso
mkdir -p ~/.local/bin
ln -s "$PWD/bin/cfsso" "$PWD/bin/cf" "$PWD/bin/wrangler" ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
command -v cfsso cf wrangler
```

Keep the checkout in place and add the `export PATH` line to your shell profile.
Each command should resolve under `~/.local/bin`. Omit `"$PWD/bin/cf"` if you use
Cloud Foundry's `cf`. The Wrangler wrapper falls back to `npx wrangler` if needed.

### 2. Configure your YubiKeys

Connect one key at a time. Run `age-plugin-yubikey --list` to check for an existing
hybrid identity (`age1tagpq1…`) with PIN and touch enabled. If you need a new one,
**choose a known unused PIV slot**. Never use `--force` or reset PIV to make room.

On [firmware before 5.3](https://docs.yubico.com/yesdk/users-manual/application-piv/keeping-track.html),
an imported key can exist without a certificate. Check your records before writing.
The plugin numbers its slots 1–20, corresponding to PIV slots `82`–`95`.

Replace `N` with the plugin slot number. Skip the generation command if reusing an identity.

```sh
mkdir -p -m 700 ~/.config/cfsso
age-plugin-yubikey --generate --slot N --type tagpq --name cfsso --pin-policy once --touch-policy always
age-plugin-yubikey --identity --slot N > ~/.config/cfsso/yubikey-1.txt
```

Keep the generated serial and recipient comments. The identity file points to the key.
For backup access, repeat with a second YubiKey and save its identity as `yubikey-2.txt`.

### 3. Create `~/.config/cfsso/config.json`

Find the account ID on the Cloudflare dashboard's account overview. For the user ID,
use the `id` from `cf user get` while signed in, or `result.id` from `GET /user`.
Remove the second identity entry if you have one key.

```json
{
  "account_id": "<Cloudflare account ID>",
  "user_id": "<Cloudflare user ID>",
  "identities": [
    "~/.config/cfsso/yubikey-1.txt",
    "~/.config/cfsso/yubikey-2.txt"
  ]
}
```

### 4. Store the seed and test a session

In Cloudflare, open **My Profile → API Tokens → Create Token → Create Additional Tokens**.
Keep the template permissions and set an expiry. Run `cfsso seed` and paste the token
at the hidden prompt. It verifies the token and encrypts it to all configured keys
in `~/.config/cfsso/seed.age`.

Sign out of existing CLI browser sessions with `cf auth logout` and `wrangler logout`
as applicable. Remove any long-lived Cloudflare tokens from your shell and project
environment files if you want to rely solely on cfsso.

**By default**, if `deploy` expires, the wrappers can use another active role,
including `admin`. If no session is available, they let the CLI use its own credentials.
The example below enables **strict mode** to block both fallbacks.

```sh
export CFSSO_STRICT=1
cfsso login         # enter the PIV PIN when prompted, then touch the key
cfsso status
cf user get         # or wrangler whoami
```

Add `export CFSSO_STRICT=1` to your shell profile to keep it enabled.
A new login attempts to revoke earlier cfsso tokens for the same role,
including those created on other machines.

## Daily use

```sh
cfsso login
wrangler deploy
cfsso login admin
CFSSO_ROLE=admin cf user get       # select admin for this command
cfsso exec --strict -- npx wrangler deploy
cfsso logout admin --revoke        # revoke just the admin session
cfsso logout --revoke              # revoke remaining sessions at Cloudflare with the YubiKey
```

Plain `cfsso logout` removes local sessions. Copies of the tokens remain valid until
expiry or revocation. Use `--revoke` before discarding local session records.

### Strict mode

Role selection uses `--role` first, then `CFSSO_ROLE`, then `deploy`. With strict mode
enabled, even `--help` stops if the selected token is missing or has 60 seconds or less
remaining. Starting an admin session alone doesn't select it.

Direct calls such as `npx wrangler` bypass the wrappers. Use `cfsso exec --strict --`
before the command to enforce strict mode for a single invocation.

![An expired deploy session blocks the command unless the user explicitly selects a live admin session](docs/diagrams/strict-mode.png)

## Key changes and recovery

- **Lost a key?** Remove its identity from the config, revoke the old seed in
  Cloudflare, then store a new one with `cfsso seed` using the remaining key.
- **Adding a key?** Update the identity list and run `cfsso seed` again.
  Editing the config alone doesn't re-encrypt the seed.

<details>
<summary>Migrating an existing seed to hybrid encryption</summary>

Hybrid identities combine P-256 and ML-KEM-768. The plugin uses the PIN-protected
post-quantum component in software. See [age's hardware limitations](https://age-encryption.org/pq-warning).

1. Back up the encrypted seed, config and identity files together. Keep the old PIV slots.
2. Create hybrid identities in unused slots and save them under new filenames.
   Use only `age1tagpq1…` recipients in the updated config. Classical `age1yubikey1…`
   and `age1tag1…` recipients cannot be mixed with hybrid ones.
3. Create a new Cloudflare seed and run `cfsso seed`. Verify each key separately
   with `cfsso login` before revoking the old seed. If verification fails, restore
   the original config and encrypted seed together.

</details>

## Linux (experimental)

Install `pcscd`, `age` and `age-plugin-yubikey` instead of using Homebrew. macOS uses
Keychain. Linux uses `secret-tool` when available with a desktop session bus, otherwise
a private file at `$XDG_RUNTIME_DIR/cfsso/<role>.token` (mode `0600`).
Override with `CFSSO_STORE=secret-tool` or `CFSSO_STORE=runtime-file`.

Only the offline tests and dummy-token file storage have been tested on Linux.
Live YubiKey login and Secret Service storage remain unverified there.

## Tests

Run `/usr/bin/python3 -I tests/test_cfsso.py` offline. No YubiKey or Cloudflare account required.

[MIT license](LICENSE)
