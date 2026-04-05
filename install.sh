#!/usr/bin/env bash
# install.sh — Unified pry installer
# Builds GUI (primary) + CLI (secondary) in one run.
# Supports: Arch/Manjaro/EndeavourOS, Debian/Ubuntu/Kali/Parrot
#
# Flags:
#   --install     Build + install system-wide (requires sudo)
#   --uninstall   Remove pry from the system
#   --upgrade     git pull + rebuild + reinstall
#   --test        Run test suite after building
set -euo pipefail

# ─── colours ────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

step()  { echo -e "${CYAN}${BOLD}==> $*${RESET}"; }
ok()    { echo -e "${GREEN}✓ $*${RESET}"; }
warn()  { echo -e "${YELLOW}! $*${RESET}"; }
die()   { echo -e "${RED}✗ ERROR: $*${RESET}" >&2; exit 1; }

# ─── resolve script directory (project root) ────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ─── --uninstall ─────────────────────────────────────────────────────────────
if [[ "${1:-}" == "--uninstall" ]]; then
    step "Uninstalling pry"
    sudo rm -f /usr/local/bin/pry /usr/local/bin/pry-gui /usr/local/bin/pry-gui.bin
    sudo rm -f /usr/share/applications/pry-gui.desktop
    sudo rm -f /usr/share/pixmaps/pry-gui.png
    ok "pry uninstalled"
    exit 0
fi

# ─── --upgrade (pulls, then falls through to build + install) ────────────────
RUN_TESTS=false
if [[ "${1:-}" == "--upgrade" ]]; then
    step "Upgrading pry"
    git pull --ff-only || die "git pull failed"
    set -- "--install"
fi

# ─── --test flag (can combine: --install --test or standalone --test) ────────
for arg in "$@"; do
    if [[ "$arg" == "--test" ]]; then
        RUN_TESTS=true
    fi
done

BUILD_DIR="$SCRIPT_DIR/build"
mkdir -p "$BUILD_DIR"

# ─── Step 1: Detect distro ──────────────────────────────────────────────────
step "Detecting Linux distribution"

DISTRO_ID=""
DISTRO_LIKE=""

if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    DISTRO_ID="${ID:-}"
    DISTRO_LIKE="${ID_LIKE:-}"
fi

IS_ARCH=false
IS_DEBIAN=false

case "$DISTRO_ID" in
    arch|manjaro|endeavouros|garuda|artix)
        IS_ARCH=true
        ;;
    debian|ubuntu|kali|parrot|linuxmint|pop|elementary|zorin|raspbian)
        IS_DEBIAN=true
        ;;
    *)
        # fall back to ID_LIKE
        if echo "$DISTRO_LIKE" | grep -qw arch; then
            IS_ARCH=true
        elif echo "$DISTRO_LIKE" | grep -qE 'debian|ubuntu'; then
            IS_DEBIAN=true
        else
            die "Unsupported distro: '${DISTRO_ID:-unknown}'. Install GTK3 + WebKit2GTK manually, then re-run."
        fi
        ;;
esac

if $IS_ARCH; then
    ok "Detected Arch-family (${DISTRO_ID})"
else
    ok "Detected Debian-family (${DISTRO_ID})"
fi

# ─── Step 2: Check Go 1.24+ ─────────────────────────────────────────────────
step "Checking Go version (1.24+ minimum)"

if ! command -v go &>/dev/null; then
    if $IS_ARCH; then
        die "Go is not installed. Install it with: sudo pacman -S go"
    else
        die "Go is not installed. Install it from https://go.dev/dl/ or: sudo apt install golang-go"
    fi
fi

GO_VERSION_RAW="$(go version | awk '{print $3}' | sed 's/go//')"
GO_MAJOR="$(echo "$GO_VERSION_RAW" | cut -d. -f1)"
GO_MINOR="$(echo "$GO_VERSION_RAW" | cut -d. -f2)"

if [[ "$GO_MAJOR" -lt 1 ]] || { [[ "$GO_MAJOR" -eq 1 ]] && [[ "$GO_MINOR" -lt 24 ]]; }; then
    die "Go 1.24+ required, found ${GO_VERSION_RAW}. Upgrade Go and re-run."
fi

ok "Go ${GO_VERSION_RAW}"

# ─── Step 3: Install system dependencies ────────────────────────────────────
step "Installing system dependencies"

if $IS_ARCH; then
    step "  Installing Arch packages via pacman"
    sudo pacman -S --needed --noconfirm webkit2gtk-4.1 gtk3 base-devel nss
    ok "Arch system deps installed"
else
    # Debian-family: detect which webkit version is available
    step "  Detecting available WebKit2GTK version"
    if apt-cache show libwebkit2gtk-4.0-dev &>/dev/null 2>&1; then
        WEBKIT_PKG="libwebkit2gtk-4.0-dev"
        ok "Found webkit2gtk-4.0 (Debian/older Ubuntu)"
    else
        WEBKIT_PKG="libwebkit2gtk-4.1-dev"
        ok "webkit2gtk-4.0 not available — using 4.1 (Kali/Ubuntu 24.04+)"
    fi

    step "  Installing apt packages"
    sudo apt-get update -qq
    sudo apt-get install -y libgtk-3-dev "$WEBKIT_PKG" libayatana-appindicator3-dev
    ok "Debian system deps installed"
fi

# ─── Step 4: Check Node.js 18+ and npm ──────────────────────────────────────
step "Checking Node.js"

NODE_OK=false
if command -v node &>/dev/null; then
    NODE_VER_RAW="$(node --version | sed 's/v//')"
    NODE_MAJOR="$(echo "$NODE_VER_RAW" | cut -d. -f1)"
    if [[ "$NODE_MAJOR" -ge 18 ]]; then
        NODE_OK=true
        ok "Node.js ${NODE_VER_RAW}"
    else
        warn "Node.js ${NODE_VER_RAW} is too old (need 18+). Installing newer version..."
    fi
fi

if ! $NODE_OK; then
    if $IS_ARCH; then
        step "  Installing nodejs + npm via pacman"
        sudo pacman -S --needed --noconfirm nodejs npm
    else
        step "  Installing Node.js 20.x via NodeSource"
        curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
        sudo apt-get install -y nodejs
    fi
    NODE_VER_RAW="$(node --version | sed 's/v//')"
    ok "Node.js ${NODE_VER_RAW}"
fi

if ! command -v npm &>/dev/null; then
    die "npm not found after Node.js install. Please install npm manually."
fi
ok "npm $(npm --version)"

# ─── Step 5: Install Wails CLI ───────────────────────────────────────────────
step "Checking Wails CLI"

WAILS_BIN="$(go env GOPATH)/bin/wails"
WAILS_TARGET_VERSION="v2.11.0"

WAILS_CURRENT=""
if [[ -x "$WAILS_BIN" ]]; then
    WAILS_CURRENT="$("$WAILS_BIN" version 2>/dev/null | grep -oP 'v[\d.]+' | head -1 || true)"
fi

if [[ "$WAILS_CURRENT" == "$WAILS_TARGET_VERSION" ]]; then
    ok "Wails ${WAILS_CURRENT} already installed"
else
    if [[ -n "$WAILS_CURRENT" ]]; then
        warn "Wails ${WAILS_CURRENT} found, want ${WAILS_TARGET_VERSION} — reinstalling"
    else
        step "  Installing Wails ${WAILS_TARGET_VERSION}"
    fi
    go install "github.com/wailsapp/wails/v2/cmd/wails@${WAILS_TARGET_VERSION}"
    ok "Wails ${WAILS_TARGET_VERSION} installed to $(go env GOPATH)/bin/wails"
fi

# ─── Step 6: Detect WebKit build tag ────────────────────────────────────────
step "Detecting WebKit build tag for Go"

GUI_TAGS="desktop,production"

if $IS_ARCH; then
    # Arch always ships webkit2gtk-4.1
    GUI_TAGS="desktop,production,webkit2_41"
    ok "WebKit tag: webkit2_41 (Arch)"
else
    if pkg-config --exists webkit2gtk-4.0 2>/dev/null; then
        ok "pkg-config found webkit2gtk-4.0 — no extra tag needed"
    else
        GUI_TAGS="desktop,production,webkit2_41"
        ok "pkg-config found webkit2gtk-4.1 — adding webkit2_41 tag"
    fi
fi

VERSION="$(grep 'VERSION' Makefile | head -1 | awk '{print $NF}' || echo '0.1.0')"
LDFLAGS="-s -w -X github.com/loudmumble/pry/internal/config.Version=${VERSION}"

# ─── Clean old build artifacts ───────────────────────────────────────────────
step "Cleaning old build artifacts"
rm -f "$BUILD_DIR/pry" "$BUILD_DIR/pry-gui" "$BUILD_DIR/pry-gui.bin"
ok "Build directory cleaned"


# ─── Step 6b: Sync Go module dependencies ────────────────────────────────────
step "Syncing Go module dependencies"
cd "$SCRIPT_DIR"
go mod download 2>/dev/null || true
cd "$SCRIPT_DIR/gui"
go mod download 2>/dev/null || true
cd "$SCRIPT_DIR"
ok "Go modules synced"
# ─── Step 7: Build GUI (primary) ─────────────────────────────────────────────
step "Building GUI (primary) — React frontend"

cd "$SCRIPT_DIR/gui/frontend"
npm install --silent
npm run build
ok "React frontend built: gui/frontend/dist/"

step "Building GUI (primary) — Go binary"

cd "$SCRIPT_DIR/gui"
go build \
    -tags "$GUI_TAGS" \
    -ldflags "$LDFLAGS" \
    -o "$BUILD_DIR/pry-gui" \
    .

ok "GUI binary built: build/pry-gui"

# ─── Step 8: Build CLI (secondary) ───────────────────────────────────────────
step "Building CLI (secondary) — static binary"

cd "$SCRIPT_DIR"
CGO_ENABLED=0 go build \
    -ldflags "$LDFLAGS" \
    -o "$BUILD_DIR/pry" \
    .

ok "CLI binary built: build/pry"

# ─── Create config directory ─────────────────────────────────────────────────
mkdir -p "${HOME}/.pry"

# ─── Run tests (--test flag) ─────────────────────────────────────────────────
if $RUN_TESTS; then
    step "Running test suite"
    cd "$SCRIPT_DIR"
    make test
    ok "All tests passed"
fi

# ─── Step 9: Verify builds ───────────────────────────────────────────────────
step "Verifying builds"

GUI_BIN="$BUILD_DIR/pry-gui"
CLI_BIN="$BUILD_DIR/pry"

[[ -x "$GUI_BIN" ]] || die "build/pry-gui not found or not executable"
[[ -x "$CLI_BIN" ]] || die "build/pry not found or not executable"

# Verify CLI runs (GUI requires a display — skip headless check)
if "$CLI_BIN" --version &>/dev/null; then
    ok "CLI binary runs cleanly"
else
    die "CLI binary failed to execute. Check build output."
fi

# ─── Step 10: Create Wayland-first launcher ──────────────────────────────────
step "Creating Wayland-first launcher for GUI"

GUI_BIN_REAL="${BUILD_DIR}/pry-gui.bin"
mv "${GUI_BIN}" "${GUI_BIN_REAL}"

cat > "${GUI_BIN}" << 'WRAPPER'
#!/usr/bin/env bash
# pry GUI — Wayland-first launcher
# GDK_BACKEND=wayland,x11  → Wayland with X11 fallback
# WEBKIT_DISABLE_DMABUF_RENDERER=1 → compatibility fix for WebKit on some Wayland setups
export GDK_BACKEND="${GDK_BACKEND:-wayland,x11}"
export WEBKIT_DISABLE_DMABUF_RENDERER="${WEBKIT_DISABLE_DMABUF_RENDERER:-1}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/pry-gui.bin" "$@"
WRAPPER

chmod +x "${GUI_BIN}"
ok "Wayland-first launcher: build/pry-gui (wraps build/pry-gui.bin)"

# ─── Step 11: Print summary ───────────────────────────────────────────────────
GUI_SIZE="$(du -sh "$GUI_BIN_REAL" | cut -f1)"
CLI_SIZE="$(du -sh "$CLI_BIN" | cut -f1)"

echo ""
echo -e "${BOLD}${GREEN}Build complete!${RESET}"
echo ""
echo -e "  ${GREEN}✓${RESET} Version: $("$CLI_BIN" --version 2>&1 || echo 'unknown')"
echo -e "  ${GREEN}✓ pry-gui${RESET}      → ${BOLD}build/pry-gui${RESET}      (${GUI_SIZE})  ${CYAN}[GUI — desktop application]${RESET}"
echo -e "  ${GREEN}✓ pry         ${RESET} → ${BOLD}build/pry        ${RESET}  (${CLI_SIZE})  ${CYAN}[CLI — static binary, no deps]${RESET}"
echo ""
echo -e "  Run the GUI:  ${BOLD}./build/pry-gui${RESET}  (Wayland-first; wraps ./build/pry-gui.bin)"
echo -e "  Run the CLI:  ${BOLD}./build/pry --help${RESET}"
echo ""
echo -e "  ${CYAN}Shell completion:${RESET} pry completion bash >> ~/.bashrc"
echo -e "                     pry completion zsh >> ~/.zshrc"
echo -e "                     pry completion fish > ~/.config/fish/completions/pry.fish"
echo ""
if [[ "${1:-}" != "--install" ]]; then
  echo -e "  To install system-wide:  ${BOLD}./install.sh --install${RESET}  (requires sudo)"
  echo ""
fi

# ─── Step 12: System install (--install flag) ─────────────────────────────────
if [[ "${1:-}" == "--install" ]]; then
  step "Installing pry system-wide (requires sudo)"

  INSTALL_BIN_DIR="/usr/local/bin"
  INSTALL_APPS_DIR="/usr/share/applications"
  INSTALL_ICONS_DIR="/usr/share/pixmaps"

  # Remove stale binaries
  for old_bin in /usr/local/bin/pry /usr/local/bin/pry-gui /usr/local/bin/pry-gui.bin; do
      if [[ -f "$old_bin" ]]; then
          sudo rm -f "$old_bin"
          warn "Removed stale $old_bin"
      fi
  done

  # Verify builds exist
  [[ -f "$GUI_BIN_REAL" ]] || die "GUI binary not found: $GUI_BIN_REAL — run without --install first to build"
  [[ -f "$CLI_BIN" ]]      || die "CLI binary not found: $CLI_BIN — run without --install first to build"

  # Install real GUI binary
  sudo install -m 755 "$GUI_BIN_REAL" "${INSTALL_BIN_DIR}/pry-gui.bin"
  ok "Installed binary → ${INSTALL_BIN_DIR}/pry-gui.bin"

  # Install system-level Wayland-first launcher wrapper
  sudo tee "${INSTALL_BIN_DIR}/pry-gui" > /dev/null << 'SYSWRAPPER'
#!/usr/bin/env bash
# pry GUI — system Wayland-first launcher
export GDK_BACKEND="${GDK_BACKEND:-wayland,x11}"
export WEBKIT_DISABLE_DMABUF_RENDERER="${WEBKIT_DISABLE_DMABUF_RENDERER:-1}"
exec /usr/local/bin/pry-gui.bin "$@"
SYSWRAPPER
  sudo chmod 755 "${INSTALL_BIN_DIR}/pry-gui"
  ok "Installed launcher → ${INSTALL_BIN_DIR}/pry-gui"

  # Install CLI binary
  sudo install -m 755 "$CLI_BIN" "${INSTALL_BIN_DIR}/pry"
  ok "Installed CLI → ${INSTALL_BIN_DIR}/pry"

  # Install .desktop entry
  if [[ -f "${SCRIPT_DIR}/pry-gui.desktop" ]]; then
    sudo install -m 644 "${SCRIPT_DIR}/pry-gui.desktop" "${INSTALL_APPS_DIR}/pry-gui.desktop"
    ok "Installed .desktop → ${INSTALL_APPS_DIR}/pry-gui.desktop"
  else
    warn "pry-gui.desktop not found — skipping desktop entry"
  fi

  # Install icon
  ICON_SRC="${SCRIPT_DIR}/gui/build/appicon.png"
  if [[ -f "$ICON_SRC" ]]; then
    sudo install -m 644 "$ICON_SRC" "${INSTALL_ICONS_DIR}/pry-gui.png"
    ok "Installed icon → ${INSTALL_ICONS_DIR}/pry-gui.png"
  else
    warn "Icon not found at gui/build/appicon.png — skipping icon install"
  fi

  # Refresh desktop database so launchers/panels pick it up immediately
  if command -v update-desktop-database >/dev/null 2>&1; then
    sudo update-desktop-database "${INSTALL_APPS_DIR}" 2>/dev/null || true
    ok "Desktop database updated"
  fi

  # GTK icon cache (Arch uses gtk-update-icon-cache, Debian uses update-icon-caches)
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    sudo gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true
  elif command -v update-icon-caches >/dev/null 2>&1; then
    sudo update-icon-caches /usr/share/icons/hicolor 2>/dev/null || true
  fi

  echo ""
  echo -e "${BOLD}${GREEN}System install complete!${RESET}"
  echo ""
  echo -e "  ${GREEN}✓${RESET} Version: $("$CLI_BIN" --version 2>&1 || echo 'unknown')"
  echo -e "  ${GREEN}✓${RESET} Launch from application menu: ${BOLD}pry${RESET}"
  echo -e "  ${GREEN}✓${RESET} Launch from terminal:         ${BOLD}pry-gui${RESET}"
  echo -e "  ${GREEN}✓${RESET} CLI available:                ${BOLD}pry --help${RESET}"
  echo ""
  echo -e "  ${CYAN}Shell completion:${RESET} pry completion bash >> ~/.bashrc"
  echo -e "                     pry completion zsh >> ~/.zshrc"
  echo -e "                     pry completion fish > ~/.config/fish/completions/pry.fish"
  echo ""
  echo -e "  ${CYAN}Taskbar/panel:${RESET} Right-click your panel → Add launcher → search 'pry'"
  echo -e "  ${CYAN}Hyprland:${RESET}     Add to your keybind config:"
  echo -e "            ${BOLD}bind = \$mainMod, P, exec, pry-gui${RESET}"
  echo ""
fi
