#!/usr/bin/env bash
# Cumo — independent local network inventory and assessment workbench
# Developer: Cuma KURT <cumakurt@gmail.com>
# GitHub: cumakurt
# Project: Cumo
# License: AGPL-3.0-only
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/usr/local
DATA_DIR=/usr/local/cumo
DRY_RUN=false
SYSTEM_PACKAGES=true

usage() {
  cat <<'EOF'
Cumo installer
Usage: ./install.sh [--dry-run] [--prefix /usr/local] [--no-system-packages]
       (requires root; re-executes itself through sudo)

Builds Cumo and installs:
  /usr/local/bin/cumo
  /usr/local/cumo          (default workspace)
  /usr/local/cumo/nuclei   (verified static Nuclei binary and official templates)

Re-running updates changed binaries only. Current Nuclei/templates are kept.
Workspace data and community templates are preserved. Ownership of the
installation tree is normalized to root so the application can run as root.

The installer and Cumo both run as root. Start the application with sudo:
  sudo /usr/local/bin/cumo --open

Run the installer as your regular user; it re-executes itself through sudo.
--dry-run previews actions without changing the system or building.
EOF
}

while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --no-system-packages) SYSTEM_PACKAGES=false; shift ;;
    --prefix) [[ $# -ge 2 ]] || { echo "Missing --prefix path" >&2; exit 2; }; PREFIX="${2%/}"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

[[ "$(uname -s)" == Linux ]] || { echo "This installer supports Linux." >&2; exit 1; }

# The installation tree is root-owned and Cumo runs as root, so a real install
# must be root too. A dry run changes nothing, so it stays unprivileged and
# simply reports the privileged steps instead of prompting for a password.
if [[ "$(id -u)" -ne 0 ]] && ! $DRY_RUN; then
  if ! command -v sudo >/dev/null 2>&1; then
    echo "install.sh must run as root; install sudo or run it from a root shell." >&2
    exit 1
  fi
  # Re-run the script exactly as invoked, but as root. Recomputing the path from
  # the resolved script keeps --prefix and --no-system-packages intact.
  exec sudo -- bash -- "$PROJECT_DIR/$(basename -- "${BASH_SOURCE[0]}")" "$@"
fi
[[ -f "$PROJECT_DIR/Cargo.toml" ]] || { echo "Missing Cumo project: $PROJECT_DIR" >&2; exit 1; }
[[ "$PREFIX" == /* && "$PREFIX" != / ]] || { echo "Use an absolute, non-root installation prefix." >&2; exit 2; }

USE_COLOR=false
if [[ -z "${NO_COLOR:-}" && -t 1 ]]; then USE_COLOR=true; fi
if $USE_COLOR; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_CYAN=$'\033[36m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
else
  C_RESET=''
  C_BOLD=''
  C_DIM=''
  C_CYAN=''
  C_GREEN=''
  C_YELLOW=''
  C_RED=''
fi

step() { printf '%s→%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$*" "$C_RESET"; }
ok() { printf '%s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s!%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
fail() { printf '%s✗%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }
note() { printf '%s  %s%s\n' "$C_DIM" "$*" "$C_RESET"; }

run() {
  if $DRY_RUN; then
    note "would: $*"
  else
    "$@"
  fi
}

build_release() {
  local build_log build_pid started elapsed percent filled status next_report
  build_log="$(mktemp)"
  started=$SECONDS
  next_report=0
  "${cargo_command[@]}" build --release --locked --bin cumo -q \
    --manifest-path "$PROJECT_DIR/Cargo.toml" \
    --target-dir "$PROJECT_DIR/target" >"$build_log" 2>&1 &
  build_pid=$!
  trap 'kill "$build_pid" 2>/dev/null || true; wait "$build_pid" 2>/dev/null || true; rm -f -- "$build_log"; exit 130' INT TERM

  while kill -0 "$build_pid" 2>/dev/null; do
    elapsed=$((SECONDS - started))
    # Cargo does not expose a total compile-unit count; keep this explicitly
    # approximate and below 100% until the build process actually succeeds.
    percent=$((95 * elapsed / (elapsed + 30)))
    ((percent > 95)) && percent=95
    if $USE_COLOR; then
      filled=$((percent / 5))
      printf '\r\033[K%s→%s Building release binary · estimated %3d%% [%s%s]%s' \
        "$C_CYAN" "$C_RESET" "$percent" \
        "$(printf '%*s' "$filled" '' | tr ' ' '#')" \
        "$(printf '%*s' "$((20 - filled))" '' | tr ' ' '.')" "$C_RESET"
    elif [[ -t 1 ]]; then
      printf '\rBuilding release binary · estimated %3d%%' "$percent"
    elif ((percent >= next_report)); then
      printf '→ Building release binary · estimated %d%%\n' "$percent"
      next_report=$((percent + 10))
    fi
    sleep 1
  done

  if wait "$build_pid"; then
    status=0
  else
    status=$?
  fi
  trap - INT TERM
  if ((status != 0)); then
    if [[ -t 1 ]]; then printf '\r\033[K'; fi
    cat "$build_log" >&2
    rm -f -- "$build_log"
    return "$status"
  fi
  rm -f -- "$build_log"
  if [[ -t 1 ]]; then
    printf '\r\033[K%s→%s Building release binary · 100%%\n' "$C_CYAN" "$C_RESET"
  else
    printf '→ Building release binary · 100%%\n'
  fi
}

as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    run "$@"
  elif command -v sudo >/dev/null 2>&1; then
    if $DRY_RUN; then
      note "would: sudo $*"
    else
      sudo "$@"
    fi
  elif $DRY_RUN; then
    note "would need root: $*"
  else
    fail "sudo is required to install system files"
  fi
}


# The installation tree and its runtime data belong to root, matching the
# account Cumo runs as. SUDO_USER is intentionally ignored.
OWNER=root
OWNER_GROUP=root

ID=unknown
ID_LIKE=
PRETTY_NAME=Linux
# shellcheck source=/dev/null
if [[ -r /etc/os-release ]]; then . /etc/os-release; fi

# Normalize ID_LIKE: combine with ID so matching works even when ID_LIKE is empty.
DISTRO_FAMILY=" ${ID:-unknown} ${ID_LIKE:-} "

detect_distro_family() {
  case "$DISTRO_FAMILY" in
    *debian*|*ubuntu*|*linuxmint*|*pop*|*elementary*|*raspbian*|*kali*|*neon*|*zorin*)
      printf 'debian' ;;
    *fedora*|*rhel*|*centos*|*rocky*|*almalinux*|*ol*|*scientific*)
      printf 'fedora' ;;
    *arch*|*manjaro*|*endeavouros*|*artix*|*garuda*)
      printf 'arch' ;;
    *suse*)
      printf 'suse' ;;
    *alpine*)
      printf 'alpine' ;;
    *void*)
      printf 'void' ;;
    *gentoo*)
      printf 'gentoo' ;;
    *nixos*)
      printf 'nixos' ;;
    *)
      # Last-resort: check for package manager binaries
      if command -v apt-get >/dev/null 2>&1; then printf 'debian'
      elif command -v dnf    >/dev/null 2>&1; then printf 'fedora'
      elif command -v yum    >/dev/null 2>&1; then printf 'fedora'
      elif command -v pacman >/dev/null 2>&1; then printf 'arch'
      elif command -v zypper >/dev/null 2>&1; then printf 'suse'
      elif command -v apk    >/dev/null 2>&1; then printf 'alpine'
      elif command -v xbps-install >/dev/null 2>&1; then printf 'void'
      else printf 'unknown'; fi
      ;;
  esac
}

DISTRO="$(detect_distro_family)"

printf '\n%sCumo%s installer  %s%s · %s%s\n\n' \
  "$C_BOLD" "$C_RESET" "$C_DIM" "${PRETTY_NAME:-$ID}" "$(uname -m)" "$C_RESET"

missing=()
for dependency in cc make curl openssl gzip ip xdg-open jq unzip file sha256sum git; do
  if ! command -v "$dependency" >/dev/null 2>&1; then missing+=("$dependency"); fi
done

# Check for OpenSSL development headers and shared-library symlinks.
# build.rs emits cargo:rustc-link-lib=ssl and cargo:rustc-link-lib=crypto,
# so the linker needs libssl.so / libcrypto.so (not just the openssl binary).
# We look for the header file that is only present in the -dev/-devel package.
openssl_dev_found=false
for ssl_header in \
    /usr/include/openssl/ssl.h \
    /usr/local/include/openssl/ssl.h \
    /usr/include/x86_64-linux-gnu/openssl/opensslconf.h; do
  if [[ -r "$ssl_header" ]]; then openssl_dev_found=true; break; fi
done
# Also accept if the shared-library symlink is resolvable via the linker.
if ! $openssl_dev_found && \
   { ldconfig -p 2>/dev/null | grep -q 'libssl\.so[^.]' || \
     find /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu \
          /usr/lib/aarch64-linux-gnu /usr/lib64 \
          -maxdepth 2 -name 'libssl.so' 2>/dev/null | grep -q .; }; then
  openssl_dev_found=true
fi
if ! $openssl_dev_found; then missing+=(openssl-dev); fi

browser_found=false
for browser in chromium chromium-browser google-chrome google-chrome-stable; do
  if command -v "$browser" >/dev/null 2>&1; then browser_found=true; break; fi
done
if ! $browser_found; then missing+=(chromium); fi
rdp_found=false
if command -v xfreerdp3 >/dev/null 2>&1 || command -v xfreerdp >/dev/null 2>&1; then rdp_found=true; fi
if ! $rdp_found; then missing+=(freerdp); fi
desktop_helpers_found=true
for helper in Xvfb xwininfo xwd; do
  if ! command -v "$helper" >/dev/null 2>&1; then desktop_helpers_found=false; missing+=("$helper"); fi
done
oui_found=false
for database in /usr/share/hwdata/oui.txt /usr/share/ieee-data/oui.txt /var/lib/ieee-data/oui.txt; do
  if [[ -r "$database" ]]; then oui_found=true; break; fi
done
if ! $oui_found; then note "Optional IEEE OUI registry absent; interface registrants may remain unknown"; fi

# ---------------------------------------------------------------------------
# pkg_installed <pkg>  →  0 if the package is already installed, 1 otherwise.
# Checks at the package-manager level so that manually compiled binaries that
# happen to satisfy a command-v check are not confused with a missing package.
# Falls back to the command-v heuristic when the package manager query fails.
# ---------------------------------------------------------------------------
pkg_installed() {
  local pkg="$1"
  case "$DISTRO" in
    debian)
      dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q '^install ok installed'
      ;;
    fedora)
      if command -v rpm >/dev/null 2>&1; then
        rpm -q "$pkg" >/dev/null 2>&1
      else
        return 1
      fi
      ;;
    arch)
      pacman -Qi "$pkg" >/dev/null 2>&1
      ;;
    suse)
      rpm -q "$pkg" >/dev/null 2>&1
      ;;
    alpine)
      apk info -e "$pkg" >/dev/null 2>&1
      ;;
    void)
      xbps-query "$pkg" >/dev/null 2>&1
      ;;
    *)
      return 1
      ;;
  esac
}

# Filter a package list to only those not yet installed.
# Usage:  filter_missing pkg1 pkg2 ...  →  prints space-separated missing ones
filter_missing() {
  local result=()
  local pkg
  for pkg in "$@"; do
    if ! pkg_installed "$pkg"; then
      result+=("$pkg")
    fi
  done
  printf '%s\n' "${result[@]}"
}

if ((${#missing[@]})); then
  step "Installing missing packages (${missing[*]}) on ${PRETTY_NAME:-$ID}"
  if $SYSTEM_PACKAGES; then
    case "$DISTRO" in
      debian)
        # Build the full desired package list first, then filter to missing ones.
        #
        # libssl-dev   — build-time: rustc-link-lib=ssl + rustc-link-lib=crypto in build.rs
        #                src/tls.rs and src/backup_crypto.rs call OpenSSL FFI directly.
        #                Without libssl-dev the linker cannot find -lssl / -lcrypto.
        # pkg-config   — build-time: helps Cargo locate native libraries; absent on many
        #                minimal Kali installs.
        # openssh-client — runtime: auth_attempt.rs spawns ssh(1) for SSH credential tests.
        wanted=(
          build-essential
          libssl-dev
          pkg-config
          curl
          ca-certificates
          openssl
          gzip
          jq
          unzip
          file
          coreutils
          git
          iproute2
          xdg-utils
          openssh-client
        )
        if ! $desktop_helpers_found; then wanted+=(xvfb x11-utils x11-apps); fi
        if ! $browser_found; then
          # Kali ships 'chromium' in its own repository; Debian/Ubuntu may use
          # 'chromium-browser' as the package name on older releases.
          if command -v apt-cache >/dev/null 2>&1 && apt-cache show chromium >/dev/null 2>&1; then
            wanted+=(chromium)
          else
            wanted+=(chromium-browser)
          fi
        fi
        if ! $rdp_found; then
          # Prefer the newer FreeRDP 3 package when available (Kali 2024+, Debian 13+).
          if command -v apt-cache >/dev/null 2>&1 && apt-cache show freerdp3-x11 >/dev/null 2>&1; then
            wanted+=(freerdp3-x11)
          else
            wanted+=(freerdp2-x11)
          fi
        fi
        if ! $oui_found; then wanted+=(ieee-data); fi
        # Only install what is actually missing to avoid redundant apt-get runs.
        mapfile -t packages < <(filter_missing "${wanted[@]}")
        if ((${#packages[@]})); then
          note "Packages to install: ${packages[*]}"
          as_root env DEBIAN_FRONTEND=noninteractive apt-get -qq update
          as_root env DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends "${packages[@]}"
        else
          note "All Debian/Ubuntu/Kali packages already installed; skipping apt-get"
        fi
        ;;
      fedora)
        manager=dnf; command -v dnf >/dev/null 2>&1 || manager=yum
        # openssl-devel — build-time: -lssl -lcrypto (equivalent of Debian's libssl-dev)
        # openssh-clients — runtime: ssh(1) for SSH credential tests
        wanted=(gcc gcc-c++ make curl ca-certificates openssl-devel gzip jq unzip file coreutils git iproute xdg-utils openssh-clients)
        if ! $desktop_helpers_found; then wanted+=(xorg-x11-server-Xvfb xwininfo xwd); fi
        if ! $browser_found; then wanted+=(chromium); fi
        if ! $rdp_found;    then wanted+=(freerdp);   fi
        mapfile -t packages < <(filter_missing "${wanted[@]}")
        if ((${#packages[@]})); then
          note "Packages to install: ${packages[*]}"
          as_root "$manager" -q install -y "${packages[@]}"
        else
          note "All RPM packages already installed; skipping $manager"
        fi
        ;;
      arch)
        # openssl — provides both the binary and dev headers on Arch
        # openssh — runtime: ssh(1) for SSH credential tests
        wanted=(base-devel openssl curl ca-certificates gzip jq unzip file coreutils git iproute2 xdg-utils openssh)
        if ! $desktop_helpers_found; then wanted+=(xorg-server-xvfb xorg-xwininfo xorg-xwd); fi
        if ! $browser_found; then wanted+=(chromium); fi
        if ! $rdp_found;    then wanted+=(freerdp);   fi
        # pacman --needed already skips installed packages; pass the full list.
        note "Packages requested: ${wanted[*]}"
        as_root pacman -S --needed --noconfirm --quiet "${wanted[@]}"
        ;;
      suse)
        # libopenssl-devel — build-time: -lssl -lcrypto
        # openssh-clients  — runtime: ssh(1) for SSH credential tests
        wanted=(gcc gcc-c++ make curl ca-certificates libopenssl-devel gzip jq unzip file coreutils git iproute2 xdg-utils openssh-clients)
        if ! $desktop_helpers_found; then wanted+=(xorg-x11-server-Xvfb xwininfo xwd); fi
        if ! $browser_found; then wanted+=(chromium); fi
        if ! $rdp_found;    then wanted+=(freerdp);   fi
        mapfile -t packages < <(filter_missing "${wanted[@]}")
        if ((${#packages[@]})); then
          note "Packages to install: ${packages[*]}"
          as_root zypper --non-interactive --quiet install --no-recommends "${packages[@]}"
        else
          note "All zypper packages already installed; skipping zypper"
        fi
        ;;
      alpine)
        # openssl-dev — build-time: -lssl -lcrypto (header + .so symlink)
        # openssh-client — runtime: ssh(1) for SSH credential tests
        wanted=(build-base openssl-dev curl ca-certificates openssl gzip jq unzip file coreutils git openssh-client)
        if ! $desktop_helpers_found; then wanted+=(xvfb xwininfo xwd); fi
        if ! $browser_found; then wanted+=(chromium); fi
        if ! $rdp_found;    then wanted+=(freerdp);   fi
        mapfile -t packages < <(filter_missing "${wanted[@]}")
        if ((${#packages[@]})); then
          note "Packages to install: ${packages[*]}"
          as_root apk add --quiet "${packages[@]}"
        else
          note "All Alpine packages already installed; skipping apk"
        fi
        ;;
      void)
        # libressl-devel or openssl-devel — build-time: -lssl -lcrypto
        # openssh — runtime: ssh(1) for SSH credential tests
        wanted=(base-devel openssl-devel curl ca-certificates openssl gzip jq unzip file coreutils git iproute2 xdg-user-dirs openssh)
        if ! $desktop_helpers_found; then wanted+=(xorg-server-xvfb xwininfo xwd); fi
        if ! $browser_found; then wanted+=(chromium); fi
        if ! $rdp_found;    then wanted+=(freerdp);   fi
        mapfile -t packages < <(filter_missing "${wanted[@]}")
        if ((${#packages[@]})); then
          note "Packages to install: ${packages[*]}"
          as_root xbps-install -Sy "${packages[@]}"
        else
          note "All XBPS packages already installed; skipping xbps-install"
        fi
        ;;
      gentoo)
        fail "Gentoo detected. Please emerge the required packages manually, then rerun with --no-system-packages. Missing: ${missing[*]}"
        ;;
      nixos)
        fail "NixOS detected. Please add the required packages to your configuration, then rerun with --no-system-packages. Missing: ${missing[*]}"
        ;;
      *)
        fail "Unsupported distribution '${ID:-unknown}'. Install ${missing[*]}, then rerun with --no-system-packages."
        ;;
    esac
    ok "Packages ready"
  elif ! $DRY_RUN; then
    fail "Install missing components first, or omit --no-system-packages"
  else
    note "would install: ${missing[*]}"
  fi
else
  ok "Dependencies present — nothing to install"
fi

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  step "Installing Rust toolchain"
  if $DRY_RUN; then
    note "would install rustup minimal stable"
  else
    rustup_script="$(mktemp)"
    trap 'rm -f -- "${rustup_script:-}"' EXIT
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o "$rustup_script"
    sh "$rustup_script" -y --profile minimal --no-modify-path >/dev/null
    rm -f -- "$rustup_script"
    trap - EXIT
  fi
  ok "Rust installed"
fi

cargo_command=(cargo)
if command -v rustc >/dev/null 2>&1; then
  rust_version="$(rustc --version | awk '{print $2}')"
  rust_minor="$(printf '%s' "$rust_version" | cut -d. -f2)"
  rust_major="$(printf '%s' "$rust_version" | cut -d. -f1)"
  if [[ "$rust_major" -lt 1 || ( "$rust_major" -eq 1 && "$rust_minor" -lt 94 ) ]]; then
    if ! command -v rustup >/dev/null 2>&1; then fail "Rust 1.94+ is required"; fi
    step "Updating Rust to stable"
    if $DRY_RUN; then
      note "would: rustup toolchain install stable --profile minimal"
    else
      rustup toolchain install stable --profile minimal >/dev/null
    fi
    cargo_command=(cargo +stable)
    ok "Rust updated"
  fi
fi

updating=false
if [[ -e "$PREFIX/bin/cumo" || -e "$PREFIX/lib/cumo" ]]; then
  updating=true
fi

step "Building release binary"
if $DRY_RUN; then
  note "would: cargo build --release --locked --bin cumo -q"
else
  build_release || fail "Release build failed"
fi
ok "Build complete"

# Replace the destination name instead of truncating it. A running process
# keeps the previous inode, and opening that file for writing can fail with
# "Text file busy".
replace_binary() {
  local source="$1"
  local destination="$2"
  local stage
  if $DRY_RUN; then
    as_root install -m 0755 "$source" "${destination}.new"
    as_root mv -f -- "${destination}.new" "$destination"
    return 0
  fi
  stage="$(mktemp)"
  cp -- "$source" "$stage"
  as_root install -m 0755 "$stage" "${destination}.new"
  as_root mv -f -- "${destination}.new" "$destination"
  rm -f -- "$stage"
}

if $updating; then step "Updating existing installation at $PREFIX"; else step "Installing to $PREFIX"; fi
if [[ -e "$PREFIX/lib/cumo" ]]; then
  warn "Removing legacy Python runtime at $PREFIX/lib/cumo"
  as_root rm -rf -- "$PREFIX/lib/cumo"
fi
if [[ ! -d "$PREFIX/bin" ]]; then as_root install -d -m 0755 "$PREFIX/bin"; fi
if $DRY_RUN; then
  note "would compare the built Cumo binary and replace it only if changed"
elif [[ -x "$PREFIX/bin/cumo" ]] && cmp -s -- "$PROJECT_DIR/target/release/cumo" "$PREFIX/bin/cumo"; then
  ok "Cumo binary is already current; no replacement needed"
else
  replace_binary "$PROJECT_DIR/target/release/cumo" "$PREFIX/bin/cumo"
fi
as_root chown "$OWNER:$OWNER_GROUP" "$PREFIX/bin/cumo"
as_root chmod 0755 "$PREFIX/bin/cumo"
ok "Binary: $PREFIX/bin/cumo (owned by $OWNER:$OWNER_GROUP)"

step "Workspace directory $DATA_DIR"
if [[ ! -d "$DATA_DIR" ]]; then as_root install -d -m 0750 -o "$OWNER" -g "$OWNER_GROUP" "$DATA_DIR"; fi
# Normalize an existing tree so an earlier user-owned install can never leave a
# root-run Cumo with files it is not allowed to read or a Nuclei binary the
# ownership check refuses. Contents are preserved; only ownership changes.
as_root chown -R "$OWNER:$OWNER_GROUP" "$DATA_DIR"
as_root chmod 0750 "$DATA_DIR"
ok "Data dir: $DATA_DIR (contents preserved, owned by $OWNER:$OWNER_GROUP)"

step "Shared NVD cache $DATA_DIR/nvd"
as_root install -d -m 0750 -o "$OWNER" -g "$OWNER_GROUP" "$DATA_DIR/nvd"
as_root chown -R "$OWNER:$OWNER_GROUP" "$DATA_DIR/nvd"
ok "Shared NVD cache ready; existing feed archives preserved"

step "Checking Nuclei and official templates; installing only missing components or updates"
if [[ ! -d "$DATA_DIR/nuclei" ]]; then as_root install -d -m 0750 -o "$OWNER" -g "$OWNER_GROUP" "$DATA_DIR/nuclei"; fi
as_root bash "$PROJECT_DIR/tools/install-nuclei.sh" "$DATA_DIR/nuclei" "$OWNER"
if ! $DRY_RUN; then
  # The helper only touches what it installs; normalize the rest so a previous
  # user-owned template tree cannot break a root-run scan.
  as_root chown -R "$OWNER:$OWNER_GROUP" "$DATA_DIR/nuclei"
  as_root chmod 0755 "$DATA_DIR/nuclei/nuclei" 2>/dev/null || true
  as_root chmod 0750 "$DATA_DIR/nuclei"
fi
ok "Nuclei: $DATA_DIR/nuclei/nuclei (owned by $OWNER:$OWNER_GROUP)"

if ! $DRY_RUN; then
  "$PREFIX/bin/cumo" --help >/dev/null
fi

printf '\n'
if $DRY_RUN; then
  ok "Dry run finished — no system changes"
else
  if $updating; then
    ok "Update complete"
  else
    ok "Installation complete"
  fi
  printf '\n'
  printf '  %sBinary%s   %s/bin/cumo\n' "$C_BOLD" "$C_RESET" "$PREFIX"
  printf '  %sData%s     %s\n' "$C_BOLD" "$C_RESET" "$DATA_DIR"
  printf '  %sStart%s    sudo %s/bin/cumo --open\n' "$C_BOLD" "$C_RESET" "$PREFIX"
  printf '  %sURL%s      http://127.0.0.1:8362\n' "$C_BOLD" "$C_RESET"
  printf '  %sLicense%s  AGPL-3.0-only · Cuma KURT\n' "$C_BOLD" "$C_RESET"
  printf '\n'
  if $updating && command -v pgrep >/dev/null 2>&1 && pgrep -x cumo >/dev/null 2>&1; then
    warn "Cumo is still running — restart it to load this update"
  fi
fi
