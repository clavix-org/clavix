# Clavix

[![CI](https://github.com/clavix-org/clavix/actions/workflows/ci.yml/badge.svg)](https://github.com/clavix-org/clavix/actions/workflows/ci.yml)
[![CodeQL](https://github.com/clavix-org/clavix/actions/workflows/codeql.yml/badge.svg)](https://github.com/clavix-org/clavix/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/clavix-org/clavix?include_prereleases&sort=semver)](https://github.com/clavix-org/clavix/releases)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20windows-lightgrey)](https://github.com/clavix-org/clavix/releases)
[![Built with Tauri](https://img.shields.io/badge/built%20with-Tauri%202-24C8DB?logo=tauri&logoColor=white)](https://tauri.app)
[![Website](https://img.shields.io/badge/website-clavix.org-175ddc)](https://clavix.org)

🌐 **Website: [clavix.org](https://clavix.org)** · [Code signing policy](CODE_SIGNING.md)

> ⚠️ **Alpha software.** Do not use with a real Vaultwarden vault yet.
> The cryptography has not been independently audited, no stable release
> has shipped, and a significant portion of the code was produced with
> AI assistance under human review. See [DISCLAIMER.md](DISCLAIMER.md)
> for the full picture before you clone.

**A modern desktop client for Vaultwarden and Bitwarden.**

Clavix is an alternative to the official Bitwarden client and Keyguard,
built for the self-hosted Vaultwarden community. The goal: finally
provide a comfortable tree-based vault with drag & drop, the way
KeePassXC has offered for years.

**Status: alpha, read+write** — item create/edit, full 2FA, an embedded
SSH agent, KeePassXC import and a security audit all work today.

## What Clavix can do today

Against a real Vaultwarden instance, Clavix:

- **signs you in** (email + master password, PBKDF2 and Argon2id
  KDFs), with full **2FA support**: TOTP, YubiKey OTP, and **WebAuthn
  / FIDO2** — Clavix drives the hardware key over CTAP2/HID itself
  so it works even though the desktop app doesn't run under the
  vault's domain;
- **persists the session locally** under `~/.local/share/clavix/` —
  restart lands on an *Unlock* screen that only asks for the master
  password; the access token auto-refreshes 60 s before expiry and the
  refresh token on disk is encrypted under the user key;
- **unlocks with a Yubikey** (optional) — after enrolment, touching a
  registered FIDO2 token releases the cached user key without the master
  password (CTAP2 `hmac-secret`, like Bitwarden Web's "PRF Unlock"). The
  master password stays accepted as fallback, and rotating it on another
  client invalidates the wrap instead of producing wrong decrypts;
- syncs the full vault (items, folders, collections, organizations),
  **encrypting and decrypting everything client-side** (AES-256-CBC +
  HMAC-SHA256 personal, RSA-OAEP-SHA1 org keys), on unlock, on demand,
  and **every 30 min in the background** (cadence configurable in
  Préférences, down to off);
- **creates, edits and deletes items** (logins, secure notes, cards,
  identities, SSH keys) in your personal vault or inside an organization
  you belong to;
- **auto-locks** after your idle window, with a tokio watchdog that drops
  the in-memory session even if the WebView freezes;
- **lives in the system tray**: the X and `_` buttons hide into the tray
  by default (KeePassXC / Bitwarden Desktop semantics); switch either to
  quit / minimise-to-taskbar in Préférences;
- **tray appearance and login startup**: choose Color, White or Black in
  Preferences → Window. Enable “Start Clavix in the system tray” to launch
  hidden at login with the vault locked. Normal launches open the window;
  disabling the toggle removes the login-startup registration. On Linux,
  your desktop must support tray icons (GNOME may require an extension);
- **generates TOTP codes** live from the stored secret (`otpauth://` URIs
  with custom period, digits, hash), and **scans QR codes** through the
  camera to fill the TOTP field;
- **rates password strength** where you choose one — the generator shows
  exact entropy in bits (it reacts when you drop a character class,
  which a guessability score cannot), the editor and the item view show
  a zxcvbn score. Scoring happens in Rust, so the item view can show the
  strength of a password that is **still masked** and never crossed the
  IPC boundary, and so the editor can never contradict the audit;
- keeps an **encrypted SQLite cache**, so the next unlock shows the vault
  instantly; when the server is unreachable the unlock falls back to that
  cache and opens the vault **read-only** (standalone mode);
- **exports an encrypted backup** protected by a password of your choosing
  (Argon2id, every item type), and can reopen one **with no server and no
  account** — the emergency-restore path;
- shows all items with live substring search (name, username, URL and,
  unless turned off, notes) and **favicons** for logins
  (emoji fallback per type when unavailable);
- navigates a hierarchical **TreeView** from the Bitwarden `/` naming
  convention (personal folders + org collections), with a draggable
  splitter to resize it;
- shows item details with masked fields, one-click copy, and **clipboard
  clearing after 30 seconds**;
- **drag & drops items** onto folders or org collections — including
  personal → org (automatic share + re-encryption), cross-org transfer,
  and all cipher types — and **whole folders** to rearrange the tree,
  cascade-renaming sub-folders on the server;
- **right-click any folder** to rename or delete it (Vaultwarden's web UI
  has no delete control today), including the synthetic path-only parents
  the tree builds from `parent/child` names; both cascade through every
  descendant, so deleting `work` also drops `work/projects`. Same-name
  server folders stay separate instead of being merged;
- runs a **security audit** (🛡) combining HIBP k-anonymity lookups with
  local **reused** and **weak** password detection (zxcvbn ≤ 2);
- **imports a KeePassXC CSV or KDBX export**, creating a folder per
  *Group* on the fly (📥), and reads back its own encrypted backups —
  cards, identities and SSH keys included, which the CSV schema cannot
  carry;
- embeds an **SSH agent** on every platform: exposes the Ed25519, RSA
  and ECDSA (NIST P-256/384/521) keys from your vault so `ssh`, `git`,
  `scp`, … use them without the private keys ever touching disk — over
  a Unix socket on Linux and macOS, over the `openssh-ssh-agent` named
  pipe and PuTTY's Pageant IPC on Windows. **Prefer Ed25519:** ECDSA
  signing relies on `crypto-bigint` 0.5, which has an open timing
  advisory ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html))
  with no fix on that line yet. Ed25519 and RSA keys don't use it.
- on Linux and macOS, can involve your **phone** in SSH logins, with the
  [Clavix Approve](https://github.com/clavix-org/clavix-approve) app:
  approve the agent's confirmations on the phone instead of the desktop
  dialog, or sign with the phone's own key while the vault is locked.
  Both are off until you pair a phone in *Preferences → SSH agent*, and
  go through a relay (`https://approve.clavix.org` by default, or your
  own) that only sees sealed messages. See
  [THREAT_MODEL.md](THREAT_MODEL.md) for what this changes.
- on Linux and macOS, also works with **no vault at all** ("phone
  only"): no server, no account, no master password. Choose it at first
  launch, scan the QR code with Clavix Approve, and Clavix is the SSH
  agent of your phone: the key stays on the iPhone and every login is
  confirmed there with Face ID. The screen shows the public key to put
  on your servers and the line that points `ssh` at the agent
  (`SSH_AUTH_SOCK`, or `IdentityAgent` in `~/.ssh/config`). A vault can
  be added later without pairing again. Not in the Windows build nor in
  the Flatpak.

The master password never hits the server nor the disk: only derived
values are exchanged (master password hash for authentication, master
key for local decryption). Every sensitive key (`MasterKey`,
`SymmetricKey`) derives `ZeroizeOnDrop` to wipe its memory on
destruction.

---

## Changing items from a terminal

On Linux and macOS, `clavix item …` creates and changes items in the vault that is open in the running Clavix. It is the same binary, acting as a client of the app: it never asks for the master password, holds no key, and what it changes shows up in the window at once.

Turn it on first: **Preferences > Security > Command line**. It is off by default.

```bash
# Create a login; the new item's id is printed.
pwgen -s 24 1 | clavix item create --name example.org \
    --username me --uri https://example.org --folder work --password-stdin

clavix item create --type note --name "Wi-Fi guests" --notes "code on the fridge"

# Generate an Ed25519 key pair. The private key goes into the item and is
# never shown; the public key is printed, ready for authorized_keys.
clavix item create --type ssh --name deploy-example \
    --notes "CI deploy key: repo example, secret DEPLOY_SSH_KEY, host web1"

# <item> is an id, or the exact name of exactly one item.
clavix item edit example.org --username other --favorite
clavix item edit example.org --password-stdin < new-password.txt
clavix item archive example.org
clavix item delete example.org      # to the trash
clavix item restore example.org
```

`clavix item --help` lists every option. A few deliberate limits:

- **Write-only.** No command reads an item back: nothing prints a password, a private key, a note or a list of items. The one thing printed is the public half of an SSH key the command just generated. Copying the private key out (into a CI secret, say) is done from the window.
- **No password on the command line.** It is read from standard input (`--password-stdin`), never from an argument, which other processes and the shell history would see.
- **Logins, notes and generated SSH keys** for now, in the personal vault; folders must already exist. A generated key takes the item name as its comment unless `--comment` says otherwise, and, like every SSH key in the vault, it is offered by the SSH agent the next time the agent starts.
- **Items that ask for the master password** can be trashed or archived, but not edited: the window asks for the password first, and a terminal has no way to.
- **`delete` is the trash**, never a permanent deletion.
- Clavix must be **running and unlocked**. A request does not count as activity for the auto-lock.

Under Flatpak the command is `flatpak run org.clavix.Clavix item …`. See `THREAT_MODEL.md` ("Command-Line Access") for what turning this on exposes.

## Using the SSH agent persistently

### Linux / macOS

The agent listens on `$XDG_RUNTIME_DIR/clavix/agent.sock` — usually
`/run/user/<uid>/clavix/agent.sock`. The *Infos* dialog shows the exact
path. Nothing points to it by default, so set it up once:

**For `ssh`, `git`, and GUI apps** — add a drop-in to your SSH config
(`~/.ssh/config`, or a file included from it):

```
Host *
    IdentityAgent /run/user/%i/clavix/agent.sock
```

`%i` expands to your UID. This is the more robust of the two: it also
covers GUI apps launched from the desktop menu, which don't read your
shell startup files.

**For everything else** — export the variable in `~/.bashrc` (or
`~/.zshrc`):

```sh
export SSH_AUTH_SOCK="/run/user/$(id -u)/clavix/agent.sock"
```

Doing both is a good idea. `ssh-add` in particular ignores
`~/.ssh/config` entirely and only reads `$SSH_AUTH_SOCK`, so without the
export `ssh-add -l` reports "The agent has no identities" even when
`ssh` is happily using Clavix.

The socket lives under `/run`, so it disappears on reboot and is
recreated when Clavix starts. A `Connection refused` on that path means
Clavix isn't running, not that your config is wrong.

On macOS there is no `$XDG_RUNTIME_DIR`, so the socket falls back to the
cache directory: `~/Library/Caches/clavix/agent.sock`. Use that path in
both snippets above (`IdentityAgent ~/Library/Caches/clavix/agent.sock`,
`export SSH_AUTH_SOCK="$HOME/Library/Caches/clavix/agent.sock"` in
`~/.zshrc`).

### Windows

Nothing to set up: there is no `SSH_AUTH_SOCK` story here, and no
environment variable of any kind is involved. Unlocking the vault
exposes the keys on the two endpoints Windows clients already look for:

- `\\.\pipe\openssh-ssh-agent` — the named pipe `ssh.exe`, `ssh-add`
  and Git for Windows probe on their own;
- PuTTY's **Pageant** IPC, so `plink`, `pscp` and `putty` (`-agent`)
  reach the same keys.

`ssh-add -l` is the check that settles it, and the *Infos* dialog has a
button to copy it. Only one agent can own the pipe: if the Windows
OpenSSH `ssh-agent` service (or another compatible agent) already holds
it, Clavix says so rather than starting half-working — stop that
service, or use Pageant-side clients. A real Pageant already running is
not a conflict; Clavix skips its own Pageant window and leaves it alone.

### Where is this signature going? (`session-bind`)

OpenSSH 8.9 and later tell the agent which server each connection is for
(`session-bind@openssh.com`), with a signature by that server's host key
that Clavix verifies. When signatures need confirmation (Preferences →
*Confirm before signing*), the dialog then shows:

- **Destination**: the server you are authenticating to, named from your
  `known_hosts` (hashed entries can't be named, so you get the host-key
  fingerprint instead);
- **Via**: the hosts the agent was forwarded through (`ssh -A`), if any;
- **From**, plus a warning, when the request comes from a process on a
  remote machine you forwarded the agent to.

On a connection bound for authentication, Clavix also refuses to sign a
login challenge that belongs to a different session, the same check
OpenSSH's own `ssh-agent` makes. Older clients, `git` commit signing and
PuTTY send no binding: the prompt looks as it did before. Ed25519, RSA
and ECDSA host keys are all verified.

---

## Why this project

The official Bitwarden client (Electron) has a dated UX and does not
offer real tree-drag-and-drop. Keyguard, the most serious alternative,
is read-only without a premium subscription and handles deep
hierarchies poorly. Clavix aims to fill that gap for the self-hosted
community.

## Tech stack

- **Framework** — [Tauri 2](https://tauri.app) (Rust + native WebView)
- **Frontend** — [Svelte 5](https://svelte.dev) + TypeScript + Vite
- **Backend** — Rust (Bitwarden crypto inspired by [rbw](https://github.com/doy/rbw))
- **Drag & drop** — native HTML5 (svelte-dnd-action only if sortable
  lists become needed later)
- **Local session** — JSON files under `~/.local/share/clavix/` with
  0600 permissions (cross-platform via the `dirs` crate)
- **Offline cache** — SQLite (`rusqlite` bundled) with the whole
  `SyncResponse` encrypted by the user key before being stored

> Clavix does **not** use the official Bitwarden SDK (ambiguous
> license). The crypto is reimplemented in-project, under GPL-3.0.

## Roadmap

Everything through read+write is shipped — login and 2FA, the tree view,
drag & drop (including personal → org and cross-org), full item CRUD, the
SSH agent, the security audit and KeePassXC import. See the feature list
above, or [CHANGELOG.md](CHANGELOG.md) for what landed in each version.

### Planned

- 🛂 **FIDO (`sk-*`)** SSH keys in the agent. (DSA stays out: OpenSSH itself has dropped it.)
- 🌐 **Server-side error translation** (`data.message` from the
  Vaultwarden API is still returned as-is).
- 📦 **Flathub** submission (the [Flatpak manifest](#flatpak) is in the
  repository), with start-at-login through the Background portal.
- ✅ **Code signing** for Windows builds (macOS is signed and notarized).
- 🗄️ **KDBX** (direct native KeePass file) import.

### Out of scope (for now)

Attachments, Sends, passkeys (storing them in the vault), browser
autofill.

## Development requirements

- **Rust** ≥ 1.95 (set by `parking_lot` 0.13 in `Cargo.lock`; matches
  `rust-version` in `src-tauri/Cargo.toml`)
- **Node.js** ^20.19 or ≥ 22.12 (required by Vite 8; `.nvmrc` pins 22)
- **pnpm** 11 (`packageManager` in `package.json` pins the exact
  version; `corepack enable` picks it up)

### Ubuntu / Debian

```bash
sudo apt install \
  libwebkit2gtk-4.1-dev \
  libjavascriptcoregtk-4.1-dev \
  libsoup-3.0-dev \
  libxdo-dev \
  libssl-dev \
  librsvg2-dev \
  libayatana-appindicator3-dev \
  libudev-dev \
  build-essential pkg-config curl wget file
```

> `libudev-dev` is pulled in by `hidapi` (used by the FIDO2
> WebAuthn path). Without it, `cargo build` errors out on the
> `hidapi` sys crate.

### Other platforms

See the [Tauri prerequisites](https://tauri.app/start/prerequisites/).

## Building for distributions

Packagers don't need the Tauri CLI or bundler. Both steps work offline
once `node_modules` and the crates are vendored: the build fetches
nothing from the network.

1. **Frontend:** `pnpm install --frozen-lockfile`, then `pnpm build`
   (runs `vite build`). It writes the static app to `build/`, which the
   Rust binary embeds. Test dependencies (Vitest, Testing Library) are
   not needed for this step.
2. **Binary:** from `src-tauri/`, run
   `cargo build --release --locked --features tauri/custom-protocol`.
   The `custom-protocol` feature makes the binary serve the embedded
   `build/` instead of the Vite dev server. The result is
   `src-tauri/target/release/clavix`. Run cargo from `src-tauri/`
   rather than with `--manifest-path`: cargo reads `.cargo/config.toml`,
   where vendored crates are usually set up, from the current directory,
   not from the manifest's.

The frontend build needs prebuilt rolldown and lightningcss binaries and
a WebAssembly module, which not every build system can produce. Each
release therefore also attaches `clavix-X.Y.Z-frontend.tar.gz`: the
`build/` directory of that tag, built by CI. Packagers can unpack it at
the repository root instead of step 1, and then need neither Node.js nor
npm packages. Check that it was built by the release workflow from that
tag:

```bash
gh attestation verify clavix-X.Y.Z-frontend.tar.gz --repo clavix-org/clavix \
  --signer-workflow clavix-org/clavix/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

The build and the tarball are reproducible, so a rebuild from the tag,
packed the way `release.yml` does it, gives the same SHA-256.

The build looks up these system libraries through pkg-config:
`webkit2gtk-4.1`, `javascriptcoregtk-4.1`, `libsoup-3.0`, `gtk+-3.0`,
`dbus-1` and `libudev`. The [Ubuntu / Debian](#ubuntu--debian) list
above is Tauri's generic one: a plain cargo build of Clavix doesn't use
OpenSSL, libxdo or librsvg.

What to install:

- the `clavix` binary;
- [`packaging/linux/clavix.desktop`](packaging/linux/clavix.desktop) as
  `/usr/share/applications/clavix.desktop`. Its name matches the
  window's Wayland app_id, and `StartupWMClass=clavix` covers X11;
- [`packaging/linux/org.clavix.Clavix.metainfo.xml`](packaging/linux/org.clavix.Clavix.metainfo.xml)
  as `/usr/share/metainfo/org.clavix.Clavix.metainfo.xml`, so that
  software centers list the app;
- the icons, as `/usr/share/icons/hicolor/<size>/apps/clavix.png`:
  `src-tauri/icons/32x32.png` (32x32), `128x128.png` (128x128),
  `128x128@2x.png` (256x256) and `icon.png` (512x512), plus
  `assets/clavix-logo.svg` as `scalable/apps/clavix.svg`. The other
  PNGs in `src-tauri/icons/` are for Windows.

The tray icon loads `libayatana-appindicator3` at runtime, so declare it
as a runtime dependency. It isn't needed at build time.

To link the system SQLite instead of the bundled one, build with
`LIBSQLITE3_SYS_USE_PKG_CONFIG=1`, which needs `sqlite3` ≥ 3.34.1
through pkg-config. Set it for `cargo test` too, otherwise the tests
rebuild the bundled copy.

The unit tests run offline against the vendored crates:
`cargo test --release --locked --workspace --lib --features tauri/custom-protocol`
reuses the release build. Of the prebuilt native packages in
`node_modules`, `vite build` only loads rolldown and lightningcss; the
esbuild, oxc-minify and jco-node-fs bindings can be left out, for
example with pnpm's `ignoredOptionalDependencies`.

The update check (a request to the GitHub Releases API at startup and
from the About dialog) is a default Cargo feature. Distribution packages,
which get updates from their package manager, should add
`--no-default-features` to the `cargo build` command: the check is then
not compiled in, and the About dialog says that updates come from the
distribution.

`--no-default-features` also leaves out the phone features (the
`phone-approval` feature, Linux and macOS only). To keep them, name the
feature again: `--no-default-features --features
tauri/custom-protocol,phone-approval`. It adds one git dependency,
`clavix-approve-core`, pinned by revision in `src-tauri/Cargo.toml`;
`cargo vendor` vendors it like the others.

## Flatpak

Clavix publishes its own Flatpak repository, rebuilt and signed on every
release. It is not on Flathub. To install it:

```bash
flatpak install --user https://clavix-org.github.io/clavix/org.clavix.Clavix.flatpakref
flatpak run org.clavix.Clavix
```

`flatpak update` then follows new releases. The GNOME runtime comes from
Flathub, which the install adds if the machine does not have it. Each
release also carries a single-file `clavix-<version>-x86_64.flatpak`
bundle, for an install without adding the remote first. Both are x86_64
only for now.

The repository is produced by
[`.github/workflows/flatpak.yml`](.github/workflows/flatpak.yml) from
[`packaging/flatpak/org.clavix.Clavix.yml`](packaging/flatpak/org.clavix.Clavix.yml),
which builds on the GNOME 51 runtime, from the working tree and without
network access. To build and install it yourself:

```bash
flatpak install --user flathub org.gnome.Sdk//51 \
  org.freedesktop.Sdk.Extension.rust-stable//26.08 \
  org.freedesktop.Sdk.Extension.node22//26.08
flatpak-builder --user --install --force-clean flatpak-build \
  packaging/flatpak/org.clavix.Clavix.yml
flatpak run org.clavix.Clavix
```

Every crate and npm tarball is listed in
`packaging/flatpak/cargo-sources.json` and `node-sources.json`. After
changing `src-tauri/Cargo.lock` or `pnpm-lock.yaml`, regenerate both
with `scripts/flatpak-sources.sh` (it needs `pipx install
flatpak-cargo-generator` and PyYAML) and commit them.

What the sandbox changes:

- **SSH agent:** the socket stays at `/run/user/<uid>/clavix/agent.sock`
  on the host (the manifest shares that one directory), so the [setup
  above](#linux--macos) applies unchanged.
- **Security keys and camera:** FIDO2 over HID and the QR scanner need
  `--device=all`, as Flatpak has no narrower permission for either.
- **Tray:** works where the desktop has a StatusNotifier host, as
  outside the sandbox (GNOME still needs the AppIndicator extension).
- **Exports and attachments** are saved to your Downloads folder, the
  only host folder Clavix can write to. Imports go through the file
  chooser portal, so any file you pick can be read.
- **Start at login** goes through the Background portal, which writes
  the desktop's autostart entry for Clavix; your desktop may ask you to
  allow it. If you later revoke it in the system settings, the toggle
  in Preferences won't notice until you switch it off and on again.
- **Single instance:** a second launch raises the running window, as
  outside the sandbox, through a lock in the app's runtime directory
  rather than a D-Bus name.

## Run the app in development

```bash
pnpm install
pnpm tauri dev
```

The first Rust compilation takes a few minutes (full Tauri dependency
graph). Subsequent compiles are incremental thanks to the `target/`
cache.

## End-to-end tests (optional)

The WebdriverIO suite (`pnpm test:e2e`) drives the real Tauri binary
against a disposable Vaultwarden container. On top of the base
requirements above, you need:

- **`tauri-driver`** — installed via Cargo into `~/.cargo/bin/`:

  ```bash
  cargo install tauri-driver --locked
  ```

- **WebKitWebDriver + a virtual display** on Linux:

  ```bash
  sudo apt install webkit2gtk-driver xvfb
  ```

- **Docker** + **Docker Compose plugin** — the suite boots a
  Vaultwarden container from `tests/e2e/docker-compose.yml` and tears
  it down on exit. Set `E2E_SKIP_DOCKER=1` to reuse an
  externally-managed instance.

Then build the debug binary once and run the suite under `xvfb-run`:

```bash
pnpm tauri build --debug --no-bundle
xvfb-run -a pnpm test:e2e
```

## Repository layout

```
clavix/
├── src-tauri/        Rust: the desktop app (crate `clavix`), which is
│   │                 also the Cargo workspace root
│   ├── core/         The vault engine (crate `clavix-core`) — no UI
│   │   └── src/      toolkit, no IPC, no Tauri. Buildable on its own,
│   │       │         which is the point: a second front end depends on
│   │       │         this rather than reimplementing it.
│   │       ├── api.rs       Vaultwarden HTTP client
│   │       ├── crypto.rs    Key derivation, EncString (AES / RSA),
│   │       │                encrypt / re-encrypt for server updates
│   │       ├── models.rs    API types and DTOs sent to the UI
│   │       ├── services/    Vault logic (auth token refresh, cipher
│   │       │                body builder, vault summary projection)
│   │       ├── session.rs   Session + pending-2FA material
│   │       ├── store.rs     On-disk session persistence
│   │       ├── cache.rs     Encrypted SQLite vault cache + op-log
│   │       ├── audit.rs     HIBP k-anonymity + reused/weak detection
│   │       ├── totp.rs      RFC 6238 TOTP
│   │       └── error.rs     Unified Error type, serialized as
│   │                        { code, message, data }
│   └── src/          What needs a desktop
│       ├── main.rs         Binary entry point
│       ├── lib.rs          Tauri setup + command registry
│       ├── commands/       Tauri commands, one module per domain
│       │                   (auth, vault, cipher, move_share, ssh,
│       │                   audit)
│       ├── session.rs      Binds AppState to the engine's session slots
│       ├── state.rs        AppState (session, ssh agent handle,
│       │                   tray flags, auto-lock timestamps)
│       ├── ssh_agent.rs    SSH agent (Ed25519 + RSA): Unix socket,
│       │                   Windows pipe + Pageant
│       ├── webauthn.rs     CTAP2 / HID WebAuthn path for 2FA
│       ├── yubikey_unlock.rs  hmac-secret unlock via a FIDO2 key
│       ├── auto_lock.rs    Idle + screen-lock watchdog
│       └── screen_lock.rs  Per-platform session-lock probe
├── src/              SvelteKit frontend (static output, no SSR)
│   ├── app.html
│   ├── lib/
│   │   ├── *.svelte        One component per UI area (AuthGate,
│   │   │                   VaultSidebar, CipherList, CipherDetail,
│   │   │                   CipherEditor, ImportDialog, QrScanner,
│   │   │                   TotpField, …)
│   │   ├── *.svelte.ts     Runes-based controllers
│   │   │                   (auth, vault, prefs, clipboard, drag)
│   │   ├── api.ts          Typed wrappers around Tauri commands
│   │   ├── types.ts        Shared TS types
│   │   ├── totp.ts         RFC 6238 TOTP generator (Web Crypto)
│   │   ├── csv.ts          KeePassXC CSV parser
│   │   └── paraglide/      Compiled i18n (gitignored)
│   └── routes/
│       ├── +layout.svelte  Global styles + locale bootstrap
│       └── +page.svelte    Orchestrates the controllers + layout
├── messages/{fr,en}.json   i18n source strings (paraglide-js)
├── .github/workflows/
│   ├── ci.yml              fmt + clippy + audit + svelte-check +
│   │                       vitest + cargo test
│   ├── codeql.yml          CodeQL scan
│   └── release.yml         Multi-OS release bundles
└── CHANGELOG.md            Per-version notes
```

## Security

- The master password and every derived symmetric key (`MasterKey`,
  `SymmetricKey`) derive `ZeroizeOnDrop`: their memory is wiped on
  scope exit. The password travels through `SecretString` (`secrecy`
  crate), which prevents `Debug` from leaking it into logs.
- All decryption happens **client-side**; the server never sees any
  secret in clear text.
- HMAC verification of AES-CBC ciphertext runs in **constant time**
  (`hmac::Mac::verify_slice`) before decryption.
- The clipboard is automatically cleared **30 seconds** after a copy,
  with a banner counting down.
- The session is persisted to `~/.local/share/clavix/session.json`
  (0600 permissions on Unix). Sensitive fields (`Key`, `PrivateKey`)
  stay encrypted by the stretched master key, and the OAuth2 refresh
  token is itself encrypted under the user key. Clavix still assumes
  your user disk is under your control; full-disk encryption such as
  LUKS is recommended.
- Clavix is primarily tested against **Vaultwarden**, and also works
  with **self-hosted Bitwarden** (same single-domain `/api` + `/identity`
  layout) and **Bitwarden's cloud** (bitwarden.com / bitwarden.eu) — pick
  the region from the **Server** dropdown on the login screen and Clavix
  targets the cloud's split `api.` / `identity.` endpoints. Cloud login,
  sync and item creation are verified, but it remains alpha: Vaultwarden
  is the primary target and gets the most testing.
- TLS connections trust the **system certificate store** on top of the
  public roots bundled with Clavix. A server behind a private CA, such as
  a homelab Vaultwarden, works once that CA is added to the operating
  system (`update-ca-certificates` on Debian/Ubuntu,
  `update-ca-trust` on Fedora/openSUSE, Keychain Access on macOS,
  `certutil -addstore Root` on Windows). A self-signed certificate is
  handled the same way: add it as a trusted root. The flip side is that
  any CA in that store is trusted, including one installed to inspect
  traffic, the same as for your browser.
- Release bundles carry a **build provenance attestation** (from
  releases made after this was added): a Sigstore-signed statement that
  the file was built by this repository's release workflow from the
  tagged commit. Check a download with
  `gh attestation verify <file> --repo clavix-org/clavix`. It proves
  where the binary came from, not that the code is free of bugs, and it
  is not OS code signing. macOS builds are also signed with a Developer ID
  and notarized by Apple, so Gatekeeper opens them without a warning.
  Windows builds are signed with a Certum open source certificate from
  v0.39.1 onward; SmartScreen may still warn on first launch while the
  certificate builds its reputation, see the
  [code signing policy](CODE_SIGNING.md). Maintainers set up the macOS
  signing secrets with [MACOS_SIGNING.md](MACOS_SIGNING.md) and the
  Windows ones with [WINDOWS_SIGNING.md](WINDOWS_SIGNING.md).
- Security review notes live in [SECURITY.md](SECURITY.md),
  [THREAT_MODEL.md](THREAT_MODEL.md), [CRYPTO.md](CRYPTO.md), and
  [AUDIT_SCOPE.md](AUDIT_SCOPE.md).

Vulnerabilities should be reported privately to the maintainer before
any public disclosure.

## Quality / CI

Every push and pull request against `master` triggers a GitHub
Actions workflow that runs:

- `cargo fmt --check` — Rust style.
- `cargo clippy --all-targets -- -D warnings` — strict lint.
- `cargo test` — Rust unit tests on crypto, audit, ssh agent,
  webauthn challenge parsing, cipher body builder, and the API
  helpers (`extract_*`, `normalize_base_url`).
- `cargo audit` — vulnerability scan on dependencies
  (RUSTSEC-2023-0071 on the `rsa` crate is ignored, see the comment
  in `.github/workflows/ci.yml`).
- `pnpm check` (svelte-check) — TypeScript / Svelte typing.
- `pnpm test` (vitest) — unit tests on the pure TS helpers (tree,
  filter, drag, format, generator, CSV).
- CodeQL analysis (`javascript-typescript`) on a separate workflow.

Tauri system libraries are installed on every run; the `target/`
cache is handled by `Swatinem/rust-cache`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, code style,
and PR conventions. Security-sensitive changes (`crypto.rs`,
`webauthn.rs`, `ssh_agent.rs`, session storage) should come with
matching tests.

## License

[GPL-3.0-or-later](https://www.gnu.org/licenses/gpl-3.0.html).
