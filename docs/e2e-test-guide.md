# E2E Acceptance Test Guide

## Quick Test (No Docker Required)

Already proven — run anytime:

```bash
# Create test target
pry bounty target add https://httpbin.org --name "E2E-Test" --platform custom --program e2e

# Run hunt (scanner-only mode if Ollama not running)
pry bounty hunt <target-id> --critique=false --profile quick

# Validate individual findings
pry bounty validate '{"check_name":"open-redirect","url":"https://httpbin.org/redirect-to?url=https://evil.example.com","parameter":"url","payload":"https://evil.example.com"}'
```

## Full DVWA Test (Docker Required)

Install Docker first:
```bash
# Arch Linux
sudo pacman -S docker docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
# Log out and back in

# Debian/Ubuntu
sudo apt install docker.io docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

Run DVWA:
```bash
docker run -d -p 4280:80 --name dvwa vulnerables/web-dvwa
# Wait 30 seconds for MySQL to initialize
sleep 30
# Access http://localhost:4280 → login admin/password → click "Create/Reset Database"
```

Run full bounty hunt:
```bash
# Add target
pry bounty target add http://localhost:4280 --name "DVWA" --platform custom --program dvwa-test

# Run with all features
pry bounty hunt <target-id> --critique=false --profile deep

# Expected findings (DVWA has intentional vulnerabilities):
# - SQLi (validated via timing oracle)
# - XSS (validated via headless browser if Chrome installed)
# - Command injection
# - File inclusion
# - CSRF
# - Open redirect
```

## Juice Shop Test (Docker)

```bash
docker run -d -p 3000:3000 --name juiceshop bkimminich/juice-shop
pry bounty target add http://localhost:3000 --name "Juice Shop" --platform custom --program juice
pry bounty hunt <target-id> --profile deep
```

## E2E Results (Verified 2026-04-11)

| Test | Target | Result |
|------|--------|--------|
| Crawl + subdomain enum | httpbin.org | 21 URLs, 1 subdomain, 2 live hosts |
| AI hypothesis generation | httpbin.org | Connected to Ollama, generated hypotheses |
| Open redirect validator | httpbin.org | **CONFIRMED** (100% confidence) |
| SQLi false positive | httpbin.org | **CORRECTLY REJECTED** |
| LFI false positive | httpbin.org | **CORRECTLY REJECTED** |
| XSS headless | httpbin.org | **CORRECTLY REJECTED** (no XSS present) |
| IDOR validator | httpbin.org | Ran successfully |
| Cache poison | httpbin.org | **CORRECTLY REJECTED** |
| Monitor command | httpbin.org | Baseline built, monitoring started |
| Report templates | — | FormatReport wired in Phase 7 |
| Duplicate detection | — | CheckDuplicate wired in Phase 8 |
