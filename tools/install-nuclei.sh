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
version_at_least() { [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" == "$1" ]]; }
installed_version=''
if [[ -x "$NUCLEI_ROOT/nuclei" ]]; then
  if version_output="$("$NUCLEI_ROOT/nuclei" -version 2>&1)"; then
    installed_version="$(printf '%s\n' "$version_output" | sed -nE 's/.*Nuclei Engine Version: (v[0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | head -n 1)"
  fi
fi
if [[ -n "$installed_version" ]] && version_at_least "$installed_version" "$version" && file "$NUCLEI_ROOT/nuclei" | grep -Eq 'statically linked|static-pie linked'; then
  printf '%s\n' "Nuclei $installed_version is already installed; keeping the executable."
else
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
  chown "$OWNER:$(id -gn "$OWNER")" "$NUCLEI_ROOT/nuclei" "$NUCLEI_ROOT/NUCLEI-LICENSE.md" "$NUCLEI_ROOT/release-checksums.txt" "$NUCLEI_ROOT/version.txt"
fi
# Check template metadata before invoking the updater or copying a catalog.
fetch https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest "$stage/templates-release.json"
latest_templates="$(jq -er '.tag_name' "$stage/templates-release.json")"
[[ "$latest_templates" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Unexpected template release version.' >&2; exit 1; }
installed_templates=''
if [[ -f "$NUCLEI_ROOT/templates/.cumo-update.json" ]]; then
  installed_templates="$(jq -r '.template_version // empty' "$NUCLEI_ROOT/templates/.cumo-update.json")"
fi
if [[ -d "$NUCLEI_ROOT/templates/http" && "$installed_templates" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && version_at_least "$installed_templates" "$latest_templates"; then
  printf '%s\n' "Official templates $installed_templates are current; keeping the existing catalog."
  exit 0
fi
# Seed an isolated update from the existing catalog. Community/custom files and
# previous templates remain available until the updater succeeds and activates.
mkdir "$stage/home" "$stage/templates"
if [[ -d "$NUCLEI_ROOT/templates" ]]; then
  cp -a -- "$NUCLEI_ROOT/templates/." "$stage/templates/"
fi
printf '{}\n' > "$stage/config.yaml"
(cd "$stage"; env -i PATH="$PATH" HOME="$stage/home" XDG_CONFIG_HOME="$stage/home" "$NUCLEI_ROOT/nuclei" -config "$stage/config.yaml" -ut -ud "$stage/templates" -nc)
[[ -d "$stage/templates/http" ]] || { echo 'No official HTTP templates downloaded.' >&2; exit 1; }
# Record the version actually reported by the updater, not a possibly stale API
# tag. Older installs without version metadata migrate through one staged update.
template_config="$(find "$stage/home" -name .templates-config.json -type f -print -quit)"
template_version=''
if [[ -n "$template_config" ]]; then
  template_version="$(jq -r '.["nuclei-templates-version"] // empty' "$template_config")"
fi
if [[ -n "$template_version" && ! "$template_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Unexpected installed template version.' >&2; exit 1
fi
if [[ -f "$stage/templates/.cumo-update.json" ]]; then
  jq --arg version "$template_version" --argjson updated_at "$(date +%s)" '. + {updated_at:$updated_at,template_version:$version}' "$stage/templates/.cumo-update.json" > "$stage/update.json"
else
  jq -n --arg version "$template_version" --argjson updated_at "$(date +%s)" '{updated_at:$updated_at,repositories:[],template_version:$version}' > "$stage/update.json"
fi
mv -- "$stage/update.json" "$stage/templates/.cumo-update.json"
previous="${NUCLEI_ROOT}/.previous-templates-$$"
if [[ -e "$NUCLEI_ROOT/templates" ]]; then mv -- "$NUCLEI_ROOT/templates" "$previous"; fi
if ! mv -- "$stage/templates" "$NUCLEI_ROOT/templates"; then
  if [[ -d "$previous" ]]; then mv -- "$previous" "$NUCLEI_ROOT/templates"; fi
  exit 1
fi
if [[ -d "$previous" ]]; then rm -rf -- "$previous"; fi
chown -R "$OWNER:$(id -gn "$OWNER")" "$NUCLEI_ROOT"
printf '%s\n' "Nuclei binary and templates ready in $NUCLEI_ROOT"
