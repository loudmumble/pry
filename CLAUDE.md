# Proteus

Web testing proxy with intercept, repeat, and analysis — CLI-only Go binary.

## Architecture

- **Language**: Go 1.24.2, static binary (CGO_ENABLED=0)
- **Module**: `github.com/loudmumble/proteus`
- **CLI**: Cobra command framework
- **No server**: Pure CLI tool, no Express/HTTP API

## Project Structure

```
proteus/
  main.go                      # Entry point → cmd.Execute()
  go.mod / go.sum              # Go module
  Makefile                     # Build targets
  cmd/proteus/cmd/             # Cobra commands (root, proxy, repeat, encode, etc.)
  internal/config/             # Version, defaults
  internal/proxy/              # Proxy engine, repeater, intruder, encoder, analysis, comparer
  internal/burp/               # Burp/ZAP/SARIF import/export
  internal/dom/                # DOM manipulation rules
  internal/interactsh/         # OOB testing client
  node-legacy/                 # Original Node.js code (archived)
```

## Commands

```bash
# Build
make build-local               # Build for current OS
make build-linux               # Cross-compile linux/amd64
make build-darwin              # Cross-compile darwin/arm64
CGO_ENABLED=0 go build -o proteus .  # Manual build

# Test
go test ./cmd/... ./internal/... -v -count=1
make test

# Run
./proteus proxy -p 8080        # Start intercepting proxy
./proteus intercept -p 8080    # Proxy with intercept enabled
./proteus repeat -u URL        # Send HTTP request (repeater)
./proteus encode -t base64 INPUT   # Encode data
./proteus decode -t base64 INPUT   # Decode data
./proteus hash -a sha256 INPUT     # Hash data
./proteus smart-decode INPUT       # Auto-detect and decode
./proteus analyze -u URL           # Passive security analysis
./proteus compare ITEM1 ITEM2      # Diff two strings/files
./proteus burp-import -f FILE      # Import Burp/ZAP/SARIF
./proteus burp-export -f FILE      # Export findings
./proteus dom-inject -f FILE       # DOM manipulation
./proteus interactsh             # OOB payload generation
```


## Testing

211 tests across 8 packages. All pass without external dependencies.

## Hard Rules

- No Docker — runs directly on host
- No CGO — static binary only (CGO_ENABLED=0)
- No Python — Go only
- No Express/HTTP server — CLI only
- Secrets from env only
- GitLab only — no GitHub
- `node-legacy/` is archived — do not modify
