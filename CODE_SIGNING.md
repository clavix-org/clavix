# Code signing policy

> **Status:** Windows releases are signed from v0.39.1 onward. Earlier
> Windows binaries are **not** signed. SmartScreen builds its reputation
> per certificate, so it may still warn on first launch for a while; the
> warning now names the publisher instead of "Unknown publisher".

Windows releases are signed with a
[Certum Open Source Code Signing](https://shop.certum.eu/open-source-code-signing-on-simplysign.html)
certificate. Certum issues these to individuals only, after checking
their identity, so the publisher that Windows displays is
"Open Source Developer" followed by the name of the maintainer who holds
the certificate, not "Clavix".

The certificate is held by Jériel Belaïch, who created Clavix and
maintains this repository.

## What gets signed

Only the Windows release bundles that the
[release workflow](.github/workflows/release.yml) builds from a tagged
commit of this repository:

- the `clavix.exe` executable;
- the NSIS installer (`clavix_<version>_x64-setup.exe`) and the
  uninstaller it installs;
- the MSI installer (`clavix_<version>_x64_en-US.msi`).

Nothing built on a developer's machine is ever signed. Development builds
(`dev-build.yml`), pull request builds, and binaries from forks are not
signed either.

Third-party binaries are not signed with this certificate. Clavix ships
none: every Windows binary in the bundle is compiled from the sources in
this repository and its locked Rust and npm dependencies.

The macOS bundles are signed separately with an Apple Developer ID and
notarized by Apple. Every release bundle, on every platform, also carries
a Sigstore build provenance attestation, which you can check with:

```bash
gh attestation verify <file> --repo clavix-org/clavix
```

## How a release gets signed

1. A release is cut by merging the release-please pull request, which
   creates the version tag.
2. GitHub Actions builds the bundles from that tag on GitHub-hosted
   runners.
3. During the build, each Windows file is signed with the certificate,
   whose private key never leaves Certum's SimplySign cloud service: the
   workflow sends a digest of the file and receives the signature.
4. The workflow checks every signature, and publishes nothing for Windows
   if one is missing or invalid.

The credentials that open the signing service are repository secrets,
available only to workflows run from this repository, never to pull
requests from forks.

## Team roles

| Role | Members |
| --- | --- |
| Committers and reviewers | [Upellift99](https://github.com/Upellift99) |
| Certificate holder | Jériel Belaïch ([Upellift99](https://github.com/Upellift99)) |

- **Committers** may push to this repository. Every change to `master`
  goes through a pull request and the required CI checks.
- **Reviewers** review pull requests from contributors who are not
  committers before they are merged.
- **The certificate holder** is the person Certum issued the certificate
  to, and the only one with access to the signing account.

Every team member uses multi-factor authentication on GitHub.

## Privacy policy

Clavix collects no telemetry, analytics or crash reports, and has no
account or server of its own. It makes network requests only to:

- **The Vaultwarden or Bitwarden server you configure**, to log in,
  sync and edit your vault, and to load website icons from that server's
  `/icons` endpoint. Your vault is encrypted on your device before it is
  sent; the server never sees your master password or any secret in clear
  text.
- **Have I Been Pwned** (`api.pwnedpasswords.com`), only when you run the
  security audit. Clavix sends the first 5 characters of each password's
  SHA-1 hash (k-anonymity) and compares the results locally; the
  passwords and their full hashes never leave your device.
- **GitHub** (`api.github.com`), once at startup, to check whether a newer
  release exists. The request carries no data about you or your vault
  beyond what any HTTP request reveals (IP address, the `Clavix/<version>`
  user agent). Builds made for Linux distributions and Flatpak do not
  include this check.

This program will not transfer any other information to other networked
systems unless specifically requested by the user or the person
installing or operating it.

## Reporting a problem

If you find a binary signed with this certificate that was not built
from this repository, or suspect misuse of the signing process, report it
privately as described in [SECURITY.md](SECURITY.md).
