#!/usr/bin/env bash
# Turn the OSTree repo flatpak-builder exported into the static site users
# install Clavix from: the repo itself plus the two small files that point
# at it.
#
#   scripts/flatpak-repo.sh <ostree repo> <site dir> <base url> [<gpg key id>]
#
# <site dir> ends up holding:
#
#   repo/                         the OSTree repo, summary refreshed
#   org.clavix.Clavix.flatpakref  one-click install of the app
#   clavix.flatpakrepo            adds the remote without installing
#   index.html                    the three commands, for whoever lands here
#
# With a key id, the summary is signed and the public key is embedded in the
# two files, so `flatpak install` verifies every later update. The commits
# themselves are signed earlier, by flatpak-builder's --gpg-sign. Without a
# key the site still works but only with --no-gpg-verify: that is for local
# trials, never for a published repo.
#
# The repo is rebuilt from scratch on every release and holds that release
# only. Nothing is lost: `flatpak update` moves a client to whatever commit
# the branch points at, it never needs the history in between.
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "usage: $0 <ostree repo> <site dir> <base url> [<gpg key id>]" >&2
  exit 2
fi

src="$1"
site="$2"
base="${3%/}"
key="${4:-}"

app=org.clavix.Clavix
branch=stable

if [ ! -f "$src/config" ]; then
  echo "error: $src is not an OSTree repo" >&2
  exit 1
fi

rm -rf "$site"
mkdir -p "$site"
cp -a "$src" "$site/repo"

sign=()
if [ -n "$key" ]; then
  sign=(--gpg-sign="$key")
fi

# Static deltas: a first install then fetches a handful of large files
# instead of thousands of small objects, which is what a static host serves
# well.
flatpak build-update-repo \
  --title="Clavix" \
  --comment="Desktop client for Vaultwarden and Bitwarden" \
  --homepage="https://clavix.org" \
  --default-branch="$branch" \
  --generate-static-deltas \
  --prune \
  "${sign[@]}" \
  "$site/repo"

gpgkey=""
if [ -n "$key" ]; then
  gpgkey="GPGKey=$(gpg --export "$key" | base64 -w0)"
fi

{
  echo "[Flatpak Ref]"
  echo "Name=$app"
  echo "Branch=$branch"
  echo "Title=Clavix"
  echo "Url=$base/repo/"
  echo "Homepage=https://clavix.org"
  echo "IsRuntime=false"
  echo "SuggestRemoteName=clavix"
  # Where the GNOME runtime comes from when the machine does not have it.
  echo "RuntimeRepo=https://dl.flathub.org/repo/flathub.flatpakrepo"
  if [ -n "$gpgkey" ]; then echo "$gpgkey"; fi
} > "$site/$app.flatpakref"

{
  echo "[Flatpak Repo]"
  echo "Title=Clavix"
  echo "Comment=Desktop client for Vaultwarden and Bitwarden"
  echo "Url=$base/repo/"
  echo "Homepage=https://clavix.org"
  echo "DefaultBranch=$branch"
  if [ -n "$gpgkey" ]; then echo "$gpgkey"; fi
} > "$site/clavix.flatpakrepo"

cat > "$site/index.html" <<EOF
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Clavix Flatpak repository</title>
<style>
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 42rem; margin: 3rem auto; padding: 0 1rem; }
  pre { background: #f2f4f4; padding: .75rem 1rem; overflow-x: auto; border-radius: 6px; }
  @media (prefers-color-scheme: dark) { body { background: #111; color: #eee; } pre { background: #222; } a { color: #7fd4cf; } }
</style>
<h1>Clavix Flatpak repository</h1>
<p>This is the Flatpak repository of <a href="https://clavix.org">Clavix</a>, published by the project itself. Clavix is not on Flathub.</p>
<p>Install:</p>
<pre>flatpak install --user $base/$app.flatpakref</pre>
<p>Run, and update later:</p>
<pre>flatpak run $app
flatpak update $app</pre>
<p>The GNOME runtime comes from Flathub, which the install adds if it is missing.</p>
EOF

echo "Site ready in $site:"
du -sh "$site/repo"
flatpak repo "$site/repo" --branches 2>/dev/null || true
