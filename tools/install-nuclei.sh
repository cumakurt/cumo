#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Called by install.sh after dependencies and the managed directory are ready.
set -euo pipefail
NUCLEI_ROOT="${1:?Managed Nuclei directory is required}"
OWNER="${2:?Installing user is required}"
case "$(uname -m)" in
  x86_64) architecture=amd64 ;;
  aarch64|arm64) architecture=arm64 ;;
  *) echo 'Nuclei automatic installation supports Linux amd64 and arm64.' >&2; exit 1 ;;
esac
[[ "$NUCLEI_ROOT" == /* && "$NUCLEI_ROOT" != / ]] || exit 2
if [[ -L "$NUCLEI_ROOT/templates" ]]; then echo 'Managed templates must not be a symlink.' >&2; exit 1; fi
if [[ -d "$NUCLEI_ROOT/templates" && ! -f "$NUCLEI_ROOT/templates/.cumo-update.json" ]]; then
  if [[ -n "$(find "$NUCLEI_ROOT/templates" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo 'Existing templates are not Cumo-managed. Preserve them and configure them as an additional template path.' >&2; exit 1
  fi
fi
stage="$(mktemp -d "${NUCLEI_ROOT}/.install-XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
fetch() { curl --proto '=https' --tlsv1.2 --fail --location --show-error --connect-timeout 15 --max-time 300 --retry 2 "$1" -o "$2"; }
fetch https://api.github.com/repos/projectdiscovery/nuclei/releases/latest "$stage/release.json"
version="$(jq -er '.tag_name' "$stage/release.json")"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Unexpected Nuclei release version.' >&2; exit 1; }
archive="nuclei_${version#v}_linux_${architecture}.zip"
checksums="nuclei_${version#v}_checksums.txt"
base="https://github.com/projectdiscovery/nuclei/releases/download/$version"
fetch "$base/$archive" "$stage/$archive"
fetch "$base/$checksums" "$stage/$checksums"
expected="$(awk -v name="$archive" '$2==name {print $1}' "$stage/$checksums")"
[[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Official Nuclei checksum missing.' >&2; exit 1; }
actual="$(sha256sum "$stage/$archive" | cut -d' ' -f1)"
[[ "${actual,,}" == "${expected,,}" ]] || { echo 'Nuclei checksum verification failed.' >&2; exit 1; }
# Extract only the executable; archive paths cannot write outside the staging directory.
unzip -p "$stage/$archive" nuclei > "$stage/nuclei"
chmod 0755 "$stage/nuclei"
file "$stage/nuclei" | grep -Eq 'statically linked|static-pie linked' || { echo 'The official Nuclei executable is not static; installation stopped.' >&2; exit 1; }
"$stage/nuclei" -version
printf '%s\n' "Verified official Nuclei $version ($architecture, static)."
# The running executable keeps its inode when an installation is replaced.
install -m 0755 "$stage/nuclei" "$NUCLEI_ROOT/nuclei.new"
mv -f -- "$NUCLEI_ROOT/nuclei.new" "$NUCLEI_ROOT/nuclei"
unzip -p "$stage/$archive" LICENSE.md > "$stage/NUCLEI-LICENSE.md"
install -m 0644 "$stage/NUCLEI-LICENSE.md" "$NUCLEI_ROOT/NUCLEI-LICENSE.md"
install -m 0644 "$stage/$checksums" "$NUCLEI_ROOT/release-checksums.txt"
printf '%s\n' "$version" > "$NUCLEI_ROOT/version.txt"
# Download in isolation, then activate only a successful official HTTP catalog.
mkdir "$stage/home"
printf '{}\n' > "$stage/config.yaml"
(cd "$stage"; env -i PATH="$PATH" HOME="$stage/home" XDG_CONFIG_HOME="$stage/home" "$NUCLEI_ROOT/nuclei" -config "$stage/config.yaml" -ut -ud "$stage/templates" -nc)
[[ -d "$stage/templates/http" ]] || { echo 'No official HTTP templates downloaded.' >&2; exit 1; }
printf '{"updated_at":%s,"repositories":[]}\n' "$(date +%s)" > "$stage/templates/.cumo-update.json"
# Preserve configured community repositories across installer upgrades.
if [[ -d "$NUCLEI_ROOT/templates/community" ]]; then cp -a -- "$NUCLEI_ROOT/templates/community" "$stage/templates/community"; fi
previous="${NUCLEI_ROOT}/.previous-templates-$$"
if [[ -e "$NUCLEI_ROOT/templates" ]]; then mv -- "$NUCLEI_ROOT/templates" "$previous"; fi
if ! mv -- "$stage/templates" "$NUCLEI_ROOT/templates"; then
  if [[ -d "$previous" ]]; then mv -- "$previous" "$NUCLEI_ROOT/templates"; fi
  exit 1
fi
if [[ -d "$previous" ]]; then rm -rf -- "$previous"; fi
chown -R "$OWNER:$(id -gn "$OWNER")" "$NUCLEI_ROOT"
printf '%s\n' "Nuclei binary and templates installed in $NUCLEI_ROOT"
