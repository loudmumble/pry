.PHONY: build build-local build-linux build-darwin build-win build-android build-all \
        build-gui build-gui-linux build-gui-windows build-gui-darwin build-frontend install-wails \
        install-gui-deps install-gui-deps-arch install-gui-deps-apt \
        install install-gui upgrade test verify-evidence clean all

BINARY_NAME  := pry
GUI_NAME     := pry-gui
BUILD_DIR    := build
VERSION      := $(shell cat VERSION 2>/dev/null || echo "0.1.0")
LDFLAGS      := -s -w -X github.com/loudmumble/pry/internal/config.Version=$(VERSION)
GUI_LDFLAGS  := -s -w -X github.com/loudmumble/pry/internal/config.Version=$(VERSION)
# Auto-detect webkit2gtk: prefer 4.0, fall back to 4.1 (Kali/Ubuntu 24+)
HAS_WEBKIT40 := $(shell pkg-config --exists webkit2gtk-4.0 2>/dev/null && echo yes)
GUI_TAGS_BASE := desktop,production
ifdef HAS_WEBKIT40
GUI_TAGS     := $(GUI_TAGS_BASE)
else
GUI_TAGS     := $(GUI_TAGS_BASE),webkit2_41
endif

# ─────────────────────────────────────────────
# CLI (CGO_ENABLED=0, fully static)
# ─────────────────────────────────────────────

build-local:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

build: build-local

build-linux:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 .

build-darwin:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 .
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 .

build-win:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-win-amd64.exe .

build-android:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-android-arm64 .

# Cross-compile the CLI for all supported OS/arch targets
build-all: build-linux build-darwin build-win build-android

# ─────────────────────────────────────────────
# GUI (Wails v2 desktop — requires GTK3+WebKit)
# ─────────────────────────────────────────────
# System deps (Debian/Ubuntu <24):
#   sudo apt install -y libgtk-3-dev libwebkit2gtk-4.0-dev
# System deps (Kali/Ubuntu 24+) — webkit2gtk-4.0 unavailable:
#   sudo apt install -y libgtk-3-dev libwebkit2gtk-4.1-dev
#   Build auto-detects and adds -tags webkit2_41
# macOS: no extra deps needed (WebKit is built-in)

build-frontend:
	@echo "Building React frontend..."
	cd gui/frontend && npm install --silent && npm run build
	@echo "Frontend built: gui/frontend/dist/"

build-gui: build-frontend
	@mkdir -p $(BUILD_DIR)
	@echo "Building GUI binary..."
	cd gui && go build -tags $(GUI_TAGS) -ldflags="$(GUI_LDFLAGS)" -o ../$(BUILD_DIR)/$(GUI_NAME) .
	@echo "Built: $(BUILD_DIR)/$(GUI_NAME)"

build-gui-linux: build-frontend
	@mkdir -p $(BUILD_DIR)
	cd gui && GOOS=linux GOARCH=amd64 go build -tags $(GUI_TAGS) -ldflags="$(GUI_LDFLAGS)" \
		-o ../$(BUILD_DIR)/$(GUI_NAME)-linux-amd64 .
	@echo "Built: $(BUILD_DIR)/$(GUI_NAME)-linux-amd64"

# Packaged desktop builds (app + CLI in dist/), the same ones the release
# workflow publishes. Windows can be cross-compiled from Linux; macOS needs a Mac.
build-gui-windows:
	bash scripts/build-gui.sh windows/amd64 $(VERSION)

build-gui-darwin:
	bash scripts/build-gui.sh darwin/universal $(VERSION)

# Install wails CLI (alternative build method)
install-wails:
	go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
	@echo "Run: cd gui && \$$(go env GOPATH)/bin/wails build"

# Install Linux GTK/WebKit system dependencies (auto-detects distro + available webkit version)
install-gui-deps:
	@if command -v pacman >/dev/null 2>&1; then \
		echo "Arch-family detected — running install-gui-deps-arch"; \
		$(MAKE) install-gui-deps-arch; \
	elif command -v apt-get >/dev/null 2>&1; then \
		echo "Debian-family detected — running install-gui-deps-apt"; \
		$(MAKE) install-gui-deps-apt; \
	else \
		echo "Error: unsupported package manager. Install libgtk-3-dev + webkit2gtk manually."; \
		exit 1; \
	fi

# Arch/Manjaro/EndeavourOS system deps for GUI
install-gui-deps-arch:
	sudo pacman -S --needed webkit2gtk-4.1 gtk3 base-devel nss

# Debian/Ubuntu/Kali system deps for GUI (auto-selects 4.0 vs 4.1)
install-gui-deps-apt:
	@if apt-cache show libwebkit2gtk-4.0-dev >/dev/null 2>&1; then \
		echo "Installing webkit2gtk-4.0-dev..."; \
		sudo apt install -y libgtk-3-dev libwebkit2gtk-4.0-dev libayatana-appindicator3-dev; \
	else \
		echo "webkit2gtk-4.0 not available — installing 4.1 (Kali/Ubuntu 24+)..."; \
		sudo apt install -y libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev; \
	fi

# Install CLI binary to system PATH
install: build-local
	install -m 755 $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)
	@echo "Installed: /usr/local/bin/$(BINARY_NAME)"

# Build GUI + CLI then install both to system with .desktop entry and icon
# (install.sh handles the full build pipeline before installing)
install-gui:
	@bash install.sh --install

# Build GUI (primary) then CLI (secondary)
all: build-gui build-local

# Upgrade: pull latest, rebuild, reinstall binaries (no dep reinstall)
upgrade:
	git pull
	@$(MAKE) all
	sudo install -m 755 $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)
	sudo install -m 755 $(BUILD_DIR)/$(GUI_NAME) /usr/local/bin/$(GUI_NAME).bin
	@echo "✓ Upgraded to latest — $(BINARY_NAME) + $(GUI_NAME) installed"

# ─────────────────────────────────────────────
# Test + clean
# ─────────────────────────────────────────────

test:
	go test ./cmd/... ./internal/... ./pkg/... -v -count=1

# Regenerate end-to-end verification evidence into ./evidence/. Each file is the
# verbose output of a live-behavior test (the tests spin up their own httptest /
# stub-DNS servers, so no external services are required). Re-runnable any time;
# the evidence/ output is git-ignored, this target is the versioned source of truth.
EVIDENCE_DIR := evidence
verify-evidence: build-frontend
	@mkdir -p $(EVIDENCE_DIR)
	@echo "Generating verification evidence into ./$(EVIDENCE_DIR)/ ..."
	-go test ./internal/macro/     -run TestSessionHandlingE2E -count=1 -v > $(EVIDENCE_DIR)/session-handling.txt 2>&1
	-go test ./internal/proxy/     -run 'TestCustomDNSResolution|TestProxyCookieJar|TestInterceptFilterMatches|TestShouldInterceptWithFilters|TestRoundTripWithSession' -count=1 -v > $(EVIDENCE_DIR)/proxy-features.txt 2>&1
	-go test ./internal/logger/    -run 'TestLoggerFileOutput|TestLoggerFileRotation' -count=1 -v > $(EVIDENCE_DIR)/file-logging.txt 2>&1
	-go test ./internal/sequencer/ -run 'MonteCarlo|AnalyzeTokens' -count=1 -v > $(EVIDENCE_DIR)/sequencer.txt 2>&1
	-go test ./internal/proxy/     -run 'Morse|Decimal|SupportedEncodings' -count=1 -v > $(EVIDENCE_DIR)/encodings.txt 2>&1
	-go test ./cmd/...             -run 'Tracker|Macro' -count=1 -v > $(EVIDENCE_DIR)/cli-tracker-macro.txt 2>&1
	-go test ./internal/scanner/   -count=1 -v > $(EVIDENCE_DIR)/scanner.txt 2>&1
	-cd gui && go test . -run 'ExtensionsToUpdate|MacroCookieJar|MacroStepURLs' -count=1 -v > ../$(EVIDENCE_DIR)/gui-features.txt 2>&1
	@echo "----------------------------------------------------------------"
	@echo "Evidence files written to ./$(EVIDENCE_DIR)/:"
	@ls -1 $(EVIDENCE_DIR)
	@echo "----------------------------------------------------------------"
	@echo "Result summary (per file):"
	@for f in $(EVIDENCE_DIR)/*.txt; do printf "%-34s %s\n" "$$f" "$$(tail -n 2 $$f | tr '\n' ' ')"; done
	@echo "----------------------------------------------------------------"
	@! grep -lq "^FAIL" $(EVIDENCE_DIR)/*.txt || { echo "ONE OR MORE EVIDENCE SUITES FAILED — see files above"; exit 1; }
	@echo "ALL EVIDENCE SUITES PASSED"

clean:
	rm -rf $(BUILD_DIR)
	rm -rf gui/frontend/dist
	rm -rf $(EVIDENCE_DIR)
