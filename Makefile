.PHONY: build build-local build-linux build-darwin build-gui build-gui-linux \
        build-frontend install-gui-deps install test clean all

BINARY_NAME  := proteus
GUI_NAME     := proteus-gui
BUILD_DIR    := build
VERSION      := 0.1.0
LDFLAGS      := -s -w -X github.com/loudmumble/proteus/internal/config.Version=$(VERSION)
GUI_LDFLAGS  := -s -w -X github.com/loudmumble/proteus/internal/config.Version=$(VERSION)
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

# Install wails CLI (alternative build method)
install-wails:
	go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
	@echo "Run: cd gui && \$$(go env GOPATH)/bin/wails build"

# Install Linux GTK/WebKit system dependencies (auto-detects available version)
install-gui-deps:
	@if ! command -v apt-get >/dev/null 2>&1; then \
		echo "Error: install-gui-deps requires apt (Debian/Ubuntu/Kali). Install GTK3+WebKit2GTK manually."; \
		exit 1; \
	fi
	@if apt-cache show libwebkit2gtk-4.0-dev >/dev/null 2>&1; then \
		echo "Installing webkit2gtk-4.0-dev..."; \
		sudo apt install -y libgtk-3-dev libwebkit2gtk-4.0-dev; \
	else \
		echo "webkit2gtk-4.0 not available — installing 4.1 (Kali/Ubuntu 24+)..."; \
		sudo apt install -y libgtk-3-dev libwebkit2gtk-4.1-dev; \
	fi

# Install CLI binary to system PATH
install: build-local
	install -m 755 $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)
	@echo "Installed: /usr/local/bin/$(BINARY_NAME)"

# Build both CLI and GUI
all: build-local build-gui

# ─────────────────────────────────────────────
# Test + clean
# ─────────────────────────────────────────────

test:
	go test ./cmd/... ./internal/... ./pkg/... -v -count=1

clean:
	rm -rf $(BUILD_DIR)
	rm -rf gui/frontend/dist
