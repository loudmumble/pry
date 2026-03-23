// TruffleHog — High-precision secret detection
// Detects platform-specific API tokens and secrets using precise patterns for minimal false positives.

registerExtenderCallbacks({
    extensionName: "TruffleHog",
    extensionDescription: "High-precision detection of platform-specific API tokens including GitHub, GitLab, Slack, npm, and cloud provider secrets",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var secretPatterns = [
    // GitHub tokens
    {
        name: "GitHub Personal Access Token",
        pattern: /ghp_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitHub PAT immediately at github.com/settings/tokens and generate a new one with minimal scopes."
    },
    {
        name: "GitHub OAuth Access Token",
        pattern: /gho_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitHub OAuth token via the application settings."
    },
    {
        name: "GitHub User-to-Server Token",
        pattern: /ghu_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitHub user-to-server token via GitHub App settings."
    },
    {
        name: "GitHub Server-to-Server Token",
        pattern: /ghs_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "GitHub server-to-server tokens are short-lived but exposure indicates a compromised installation. Review GitHub App permissions."
    },
    {
        name: "GitHub Refresh Token",
        pattern: /ghr_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitHub refresh token and regenerate credentials."
    },
    // GitLab tokens
    {
        name: "GitLab Personal Access Token",
        pattern: /glpat-[a-zA-Z0-9_\-]{20}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitLab PAT at gitlab.com/-/profile/personal_access_tokens and create a new one."
    },
    {
        name: "GitLab Pipeline Trigger Token",
        pattern: /glptt-[a-zA-Z0-9_\-]{40}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitLab pipeline trigger token in CI/CD settings."
    },
    {
        name: "GitLab Runner Registration Token",
        pattern: /GR1348941[a-zA-Z0-9_\-]{20}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the GitLab runner registration token and re-register runners."
    },
    // Slack tokens
    {
        name: "Slack Bot Token",
        pattern: /xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Slack bot token at api.slack.com/apps and regenerate it."
    },
    {
        name: "Slack User Token",
        pattern: /xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Slack user token immediately. User tokens have broad workspace access."
    },
    {
        name: "Slack Workspace Token",
        pattern: /xoxs-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Slack workspace token. This is a legacy token with full workspace access."
    },
    {
        name: "Slack App-Level Token",
        pattern: /xapp-[0-9]-[A-Z0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{64}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Slack app-level token at api.slack.com/apps."
    },
    // npm tokens
    {
        name: "npm Access Token",
        pattern: /npm_[a-zA-Z0-9]{36}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the npm token at npmjs.com/settings/tokens and generate a new one with minimal permissions."
    },
    // PyPI tokens
    {
        name: "PyPI API Token",
        pattern: /pypi-AgEIcHlwaS5vcmc[a-zA-Z0-9_\-]{50,}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the PyPI API token at pypi.org/manage/account/token/ and create a new scoped token."
    },
    // NuGet API key
    {
        name: "NuGet API Key",
        pattern: /oy2[a-z0-9]{43}/g,
        severity: "high",
        confidence: "firm",
        remediation: "Revoke the NuGet API key at nuget.org/account/apikeys."
    },
    // Heroku
    {
        name: "Heroku API Key",
        pattern: /[hH]eroku[a-zA-Z0-9_\-]*[=:]["\s]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g,
        severity: "high",
        confidence: "firm",
        remediation: "Regenerate the Heroku API key via heroku authorizations or dashboard settings."
    },
    // DigitalOcean
    {
        name: "DigitalOcean Personal Access Token",
        pattern: /dop_v1_[a-f0-9]{64}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the DigitalOcean token at cloud.digitalocean.com/account/api/tokens."
    },
    {
        name: "DigitalOcean OAuth Token",
        pattern: /doo_v1_[a-f0-9]{64}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the DigitalOcean OAuth token."
    },
    {
        name: "DigitalOcean Refresh Token",
        pattern: /dor_v1_[a-f0-9]{64}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the DigitalOcean refresh token."
    },
    // Datadog
    {
        name: "Datadog API Key",
        pattern: /dd[a-z]{0,2}_[a-zA-Z0-9]{32,40}/g,
        severity: "high",
        confidence: "firm",
        remediation: "Revoke the Datadog API key at app.datadoghq.com/organization-settings/api-keys."
    },
    // Shopify
    {
        name: "Shopify Access Token",
        pattern: /shpat_[a-fA-F0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Shopify access token in your Shopify admin under Apps."
    },
    {
        name: "Shopify Custom App Token",
        pattern: /shpca_[a-fA-F0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Shopify custom app token."
    },
    {
        name: "Shopify Private App Password",
        pattern: /shppa_[a-fA-F0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Shopify private app password."
    },
    {
        name: "Shopify Shared Secret",
        pattern: /shpss_[a-fA-F0-9]{32}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Regenerate the Shopify shared secret."
    },
    // Hashicorp Vault
    {
        name: "Hashicorp Vault Token",
        pattern: /hvs\.[a-zA-Z0-9_\-]{24,}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Vault token immediately using 'vault token revoke'."
    },
    // Hashicorp Terraform
    {
        name: "Hashicorp Terraform Token",
        pattern: /[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9_\-]{60,}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the Terraform Cloud token at app.terraform.io/app/settings/tokens."
    }
];

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var body = resp.body;
        if (body.length < 10) return [];

        var url = req.url;
        var issues = [];

        for (var i = 0; i < secretPatterns.length; i++) {
            var sp = secretPatterns[i];
            var regex = sp.pattern;
            regex.lastIndex = 0;
            var match;
            var matchValues = [];
            var count = 0;

            while ((match = regex.exec(body)) !== null && count < 3) {
                var value = match[0];
                matchValues.push(value);
                count++;
            }

            if (matchValues.length > 0) {
                // Mask the secrets for reporting
                var masked = [];
                for (var m = 0; m < matchValues.length; m++) {
                    var v = matchValues[m];
                    if (v.length > 12) {
                        masked.push(v.substring(0, 8) + "..." + v.substring(v.length - 4));
                    } else {
                        masked.push(v.substring(0, 4) + "...");
                    }
                }

                issues.push({
                    name: "Secret Detected: " + sp.name,
                    detail: "High-confidence detection of " + sp.name + " in response from " + url +
                        ". Found " + matchValues.length + " instance(s): " + masked.join(", "),
                    severity: sp.severity,
                    confidence: sp.confidence,
                    remediation: sp.remediation,
                    url: url
                });

                callbacks.printOutput("[TruffleHog] " + sp.name + " detected at " + url + ": " + masked[0]);
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[TruffleHog] Found " + issues.length + " secret(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Hunt for Secrets (TruffleHog)", "scan");
callbacks.addContextMenuItem("Scan for API Keys & Tokens", "test-keys");
callbacks.addContextMenuItem("Find Private Keys / Certificates", "test-certs");
callbacks.printOutput("[TruffleHog] Extension loaded — scanning for " + secretPatterns.length + " high-precision secret patterns");
