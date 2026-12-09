# Clavix E2E

End-to-end tests driving the native Tauri binary via `tauri-driver` +
`WebdriverIO`. Runs on Linux only — `tauri-driver` relies on
WebKitGTK's `WebKitWebDriver`, which has no macOS/Windows counterpart.

## One-time setup

System packages:

```bash
sudo apt install webkit2gtk-driver xvfb
```

Rust & JS tooling:

```bash
cargo install tauri-driver --locked
pnpm install
```

## Running locally

Build the app in debug mode, then run the suite:

```bash
pnpm build:e2e
pnpm test:e2e
```

`build:e2e` is `tauri build --debug --no-bundle` plus
`--config src-tauri/tauri.e2e.conf.json`, which re-enables
`withGlobalTauri` for the test binary only. Production keeps it off (#147);
the specs need the global bridge because they drive
`window.__TAURI__.core.invoke` directly (see below). A plain
`pnpm tauri build --debug` produces a binary where `window.__TAURI__` is
`undefined` and every spec fails.

Headless (CI-style):

```bash
xvfb-run -a pnpm test:e2e
```

Running `pnpm test:e2e` assumes the Tauri binary already exists at
`src-tauri/target/debug/clavix`. The WebdriverIO config errors out early
if the binary or `tauri-driver` is missing, with a hint.

## Related: the attachment integration test

`src-tauri/tests/attachment_round_trip.rs` uses the same container but
none of the WebDriver stack — it drives `VaultwardenClient` directly to
prove the attachment upload/download wire format and the custom-field /
password-history round trip against a real server. Ignored by default:

```bash
docker compose -f tests/e2e/docker-compose.yml up -d
cargo run --example e2e_seed          # from src-tauri/
cargo test --test attachment_round_trip -- --ignored
```

## Specs

The suite is driven by a seeded Vaultwarden instance (Docker, port
`8765`) brought up automatically by `tests/e2e/wdio.conf.mjs` via
`docker compose`. `src-tauri/examples/e2e_seed.rs` registers two test
users and seeds a canonical fixture set:

- **Primary account** (`E2E_EMAIL`, no 2FA): one cipher of each type
  (Login, SecureNote, Card, Identity, SSH key), a TOTP-enabled login,
  a personal folder with a cipher inside, and an organization with two
  collections plus one org-scoped cipher.
- **Secondary account** (`e2e-2fa@clavix.test`, password
  `two-factor-fixture`): TOTP 2FA pre-enabled against the deterministic
  secret `JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`. Specs that exercise the
  2FA login flow can recompute valid codes from this constant via
  RFC 6238. One fixture cipher ("Behind 2FA") is seeded so sync is
  visible.

All seeding goes through the app's own crypto path (`build_cipher_body`)
so a regression in production code surfaces here before it reaches the
UI tests.

| Spec                  | What it covers                                               |
| --------------------- | ------------------------------------------------------------ |
| `smoke.spec.mjs`      | Pipeline sanity — binary launches, webview renders           |
| `login.spec.mjs`      | Onboarding → login → auto-sync shows seeded ciphers          |
| `create-cipher.spec.mjs` | `＋` → fill editor → save → new item in list             |
| `share-cipher.spec.mjs`  | Personal cipher → org collection via `share_cipher_to_collection` IPC |
| `lock-unlock.spec.mjs`   | Lock → unlock round-trip restores the vault              |
| `auto-lock.spec.mjs`     | Idle window elapses → `UnlockForm` reappears             |
| `custom-fields.spec.mjs` | Editor adds text + hidden fields; hidden value withheld by `get_cipher`, and an unrelated edit does not wipe them |
| `bulk-selection.spec.mjs` | Ctrl-click selection → bulk trash through the confirmation; a plain click drops the selection |
| `attachments.spec.mjs`   | Pick a file → upload → download → byte-for-byte compare; delete after confirmation |
| `reprompt.spec.mjs`      | Wrong master password reveals nothing; dismissal reveals nothing; the row menu is gated too |
| `cli.spec.mjs`           | `clavix item …` run as a second process: off by default; create (logins, generated SSH keys) / edit / trash / restore reach the server and the list follows without a sync; reprompt items and a locked vault are refused |
| `phone-only.spec.mjs`    | No vault: choose "phone only", pair a stand-in phone, sign a login through the agent; restart, and the agent is back with nothing to unlock |
| `phone-plain-publickey.spec.mjs` | A real `ssh` to a real `sshd` with the phone's key: a plain `publickey` login (a server older than OpenSSH 8.9) is refused by Clavix at once and the screen says why; a host-bound login still goes to the phone |

The two phone specs need no Vaultwarden. They start the reference
relay and the stand-in phone of the
[clavix-approve](https://github.com/clavix-org/clavix-approve)
repository, at the revision `src-tauri/Cargo.toml` pins, taken from
cargo's git cache or cloned once into `tests/e2e/.approve/`
(`helpers/approve.mjs`). The relay needs Python 3 with the
`cryptography` package (`python3-cryptography` on Debian and Ubuntu).
`phone-plain-publickey.spec.mjs` also runs an unprivileged `sshd` on
127.0.0.1 (`helpers/sshd.mjs`, package `openssh-server`).

The app under test gets its own runtime directory
(`$TMPDIR/clavix-e2e-run-<uid>`) and its own home directory besides its
data and configuration sandbox: the SSH agent binds its socket there,
not over the socket of a Clavix you may be running, and "start at
login" writes its entry there, not into your `~/.config/autostart`.

Two env vars to iterate locally without recycling Docker each run:

- `E2E_SKIP_DOCKER=1` — reuse an externally-managed container
- `E2E_KEEP_CONTAINER=1` — don't tear down after the suite (useful for
  inspecting Vaultwarden logs)

## Known gotchas

- `WebKitWebDriver` binds IPv6 (`::1`) by default, which breaks on IPv4-only
  environments. `wdio.conf.mjs` passes `--native-host 127.0.0.1` to
  sidestep this ([tauri-apps/tauri#3815]).
- GPU compositing in WebKitGTK misbehaves under WebDriver sessions. We
  export `WEBKIT_DISABLE_COMPOSITING_MODE=1` to force the CPU path.
- WebdriverIO v8+ has reported regressions with `tauri-driver` — we pin
  to v7. If you update, re-run the smoke before touching anything else.
- Tauri `withGlobalTauri` is off in production (#147, smaller attack
  surface) but re-enabled for the E2E binary via `build:e2e`
  (`tauri.e2e.conf.json`): several specs drive
  `window.__TAURI__.core.invoke` directly to seed the vault and to bypass
  the flaky drag-drop UI. The drag logic itself is covered by
  `drag.test.ts` on the vitest side.
- The Tauri app's data dir is sandboxed to `tests/e2e/sandbox/` via
  `XDG_DATA_HOME` so runs never touch the real `~/.local/share/clavix/`.
- Selectors match the French UI labels. A fresh profile follows the
  system language and starts in English for anything but French, so
  `loginAsSeededUser` pins the UI to French (`clavix.locale`) before
  logging in. A spec with its own login flow has to match labels in
  both languages or avoid them, like `login-totp.spec.mjs`.

[tauri-apps/tauri#3815]: https://github.com/tauri-apps/tauri/issues/3815
