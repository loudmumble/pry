// TruffleHog — Active + Passive high-precision secret detection
// Passive: Detects platform-specific API tokens in responses.
// Active: Fetches a URL and applies entropy analysis plus regex patterns.

registerExtenderCallbacks({
    extensionName: "TruffleHog",
    extensionDescription: "High-precision detection of platform-specific API tokens with entropy analysis",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var secretPatterns = [
    // GitHub tokens
    { name: "GitHub Personal Access Token", pattern: /ghp_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitHub PAT immediately at github.com/settings/tokens." },
    { name: "GitHub OAuth Access Token", pattern: /gho_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitHub OAuth token via the application settings." },
    { name: "GitHub User-to-Server Token", pattern: /ghu_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitHub user-to-server token via GitHub App settings." },
    { name: "GitHub Server-to-Server Token", pattern: /ghs_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "GitHub server-to-server tokens are short-lived but exposure indicates a compromised installation." },
    { name: "GitHub Refresh Token", pattern: /ghr_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitHub refresh token and regenerate credentials." },
    // GitLab tokens
    { name: "GitLab Personal Access Token", pattern: /glpat-[a-zA-Z0-9_\-]{20}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitLab PAT at gitlab.com/-/profile/personal_access_tokens." },
    { name: "GitLab Pipeline Trigger Token", pattern: /glptt-[a-zA-Z0-9_\-]{40}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitLab pipeline trigger token in CI/CD settings." },
    { name: "GitLab Runner Registration Token", pattern: /GR1348941[a-zA-Z0-9_\-]{20}/g, severity: "high", confidence: "certain", remediation: "Revoke the GitLab runner registration token and re-register runners." },
    // Slack tokens
    { name: "Slack Bot Token", pattern: /xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/g, severity: "high", confidence: "certain", remediation: "Revoke the Slack bot token at api.slack.com/apps." },
    { name: "Slack User Token", pattern: /xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Revoke the Slack user token immediately." },
    { name: "Slack Workspace Token", pattern: /xoxs-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Revoke the Slack workspace token." },
    { name: "Slack App-Level Token", pattern: /xapp-[0-9]-[A-Z0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{64}/g, severity: "high", confidence: "certain", remediation: "Revoke the Slack app-level token." },
    // npm/PyPI/NuGet
    { name: "npm Access Token", pattern: /npm_[a-zA-Z0-9]{36}/g, severity: "high", confidence: "certain", remediation: "Revoke the npm token at npmjs.com/settings/tokens." },
    { name: "PyPI API Token", pattern: /pypi-AgEIcHlwaS5vcmc[a-zA-Z0-9_\-]{50,}/g, severity: "high", confidence: "certain", remediation: "Revoke the PyPI API token at pypi.org/manage/account/token/." },
    { name: "NuGet API Key", pattern: /oy2[a-z0-9]{43}/g, severity: "high", confidence: "firm", remediation: "Revoke the NuGet API key at nuget.org/account/apikeys." },
    // Cloud providers
    { name: "AWS Access Key ID", pattern: /AKIA[0-9A-Z]{16}/g, severity: "high", confidence: "certain", remediation: "Rotate the AWS access key immediately via IAM console." },
    { name: "Google API Key", pattern: /AIza[0-9A-Za-z_\-]{35}/g, severity: "high", confidence: "firm", remediation: "Restrict or revoke the Google API key in Google Cloud Console." },
    { name: "Heroku API Key", pattern: /[hH]eroku[a-zA-Z0-9_\-]*[=:]["\s]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, severity: "high", confidence: "firm", remediation: "Regenerate the Heroku API key." },
    { name: "DigitalOcean Personal Access Token", pattern: /dop_v1_[a-f0-9]{64}/g, severity: "high", confidence: "certain", remediation: "Revoke the DigitalOcean token." },
    { name: "DigitalOcean OAuth Token", pattern: /doo_v1_[a-f0-9]{64}/g, severity: "high", confidence: "certain", remediation: "Revoke the DigitalOcean OAuth token." },
    { name: "DigitalOcean Refresh Token", pattern: /dor_v1_[a-f0-9]{64}/g, severity: "high", confidence: "certain", remediation: "Revoke the DigitalOcean refresh token." },
    // SaaS
    { name: "Stripe Secret Key", pattern: /sk_live_[0-9a-zA-Z]{24,}/g, severity: "high", confidence: "certain", remediation: "Rotate the Stripe secret key immediately." },
    { name: "SendGrid API Key", pattern: /SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}/g, severity: "high", confidence: "certain", remediation: "Revoke and regenerate the SendGrid API key." },
    { name: "Datadog API Key", pattern: /dd[a-z]{0,2}_[a-zA-Z0-9]{32,40}/g, severity: "high", confidence: "firm", remediation: "Revoke the Datadog API key." },
    { name: "Shopify Access Token", pattern: /shpat_[a-fA-F0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Revoke the Shopify access token." },
    { name: "Shopify Custom App Token", pattern: /shpca_[a-fA-F0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Revoke the Shopify custom app token." },
    { name: "Shopify Private App Password", pattern: /shppa_[a-fA-F0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Revoke the Shopify private app password." },
    { name: "Shopify Shared Secret", pattern: /shpss_[a-fA-F0-9]{32}/g, severity: "high", confidence: "certain", remediation: "Regenerate the Shopify shared secret." },
    // Infrastructure
    { name: "Hashicorp Vault Token", pattern: /hvs\.[a-zA-Z0-9_\-]{24,}/g, severity: "high", confidence: "certain", remediation: "Revoke the Vault token immediately." },
    { name: "Hashicorp Terraform Token", pattern: /[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9_\-]{60,}/g, severity: "high", confidence: "certain", remediation: "Revoke the Terraform Cloud token." }
];

function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    var freq = {};
    for (var i = 0; i < str.length; i++) {
        var c = str.charAt(i);
        freq[c] = (freq[c] || 0) + 1;
    }
    var entropy = 0;
    var keys = Object.keys(freq);
    for (var k = 0; k < keys.length; k++) {
        var p = freq[keys[k]] / str.length;
        entropy -= p * (Math.log(p) / Math.log(2));
    }
    return entropy;
}

function findHighEntropyStrings(body) {
    var results = [];
    // Look for quoted strings or assignments that might be secrets
    var stringPattern = /['"]([a-zA-Z0-9_\-\/+=]{20,80})['"]/g;
    var match;
    var count = 0;

    stringPattern.lastIndex = 0;
    while ((match = stringPattern.exec(body)) !== null && count < 50) {
        var candidate = match[1];
        var entropy = shannonEntropy(candidate);
        // High entropy threshold (>4.0 bits per character is suspicious)
        if (entropy > 4.0 && candidate.length >= 20) {
            // Filter out common false positives
            if (!/^[a-f0-9]+$/i.test(candidate) || candidate.length > 32) { // Skip pure hex hashes unless long
                results.push({
                    value: candidate,
                    entropy: entropy
                });
            }
        }
        count++;
    }
    return results;
}

function maskSecret(val) {
    if (val.length > 12) {
        return val.substring(0, 8) + "..." + val.substring(val.length - 4);
    }
    return val.substring(0, 4) + "...";
}

// --- Passive scanner ---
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
                matchValues.push(match[0]);
                count++;
            }

            if (matchValues.length > 0) {
                var masked = [];
                for (var m = 0; m < matchValues.length; m++) {
                    masked.push(maskSecret(matchValues[m]));
                }

                issues.push({
                    name: "Secret Detected: " + sp.name,
                    detail: "High-confidence detection of " + sp.name + " in response from " + url + ". Found " + matchValues.length + " instance(s): " + masked.join(", "),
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

// --- Active context menu handler ---

callbacks.addContextMenuItem("Hunt for Secrets (TruffleHog)", "hunt-secrets");
callbacks.registerContextMenuHandler("hunt-secrets", function(targetURL, requestData) {
    callbacks.printOutput("[TruffleHog] Fetching " + targetURL + " to hunt for secrets...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[TruffleHog] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[TruffleHog] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var totalFindings = 0;

    // Phase 1: Regex-based pattern matching
    callbacks.printOutput("[TruffleHog] Phase 1: Pattern matching against " + secretPatterns.length + " known secret formats...");

    for (var i = 0; i < secretPatterns.length; i++) {
        var sp = secretPatterns[i];
        var regex = sp.pattern;
        regex.lastIndex = 0;
        var match;
        var matchValues = [];
        var count = 0;

        while ((match = regex.exec(body)) !== null && count < 5) {
            matchValues.push(match[0]);
            count++;
        }

        if (matchValues.length > 0) {
            totalFindings += matchValues.length;
            for (var mv = 0; mv < matchValues.length; mv++) {
                callbacks.printOutput("[TruffleHog] SECRET: " + sp.name + " = " + maskSecret(matchValues[mv]));
            }
            helpers.createIssue(
                "Secret: " + sp.name,
                sp.severity,
                "Detected " + matchValues.length + " instance(s) of " + sp.name + " at " + targetURL + ". " + sp.remediation,
                targetURL
            );
        }
    }

    // Phase 2: Entropy analysis for unknown secret formats
    callbacks.printOutput("[TruffleHog] Phase 2: Entropy analysis for high-entropy strings...");

    var highEntropy = findHighEntropyStrings(body);
    if (highEntropy.length > 0) {
        callbacks.printOutput("[TruffleHog] Found " + highEntropy.length + " high-entropy string(s):");
        for (var he = 0; he < highEntropy.length; he++) {
            totalFindings++;
            var entropyStr = highEntropy[he].entropy.toFixed(2);
            callbacks.printOutput("[TruffleHog]   Entropy " + entropyStr + ": " + maskSecret(highEntropy[he].value));
        }
        if (highEntropy.length > 3) {
            helpers.createIssue(
                "High-Entropy Strings Detected",
                "medium",
                "Found " + highEntropy.length + " high-entropy strings at " + targetURL + " that may be secrets or tokens. Manual review recommended.",
                targetURL
            );
        }
    }

    // Phase 3: Check inline scripts separately
    var scriptPattern = /<script[^>]*>([\s\S]*?)<\/script>/gi;
    var scriptMatch;
    var scriptSecrets = 0;

    while ((scriptMatch = scriptPattern.exec(body)) !== null) {
        var scriptBody = scriptMatch[1];
        if (scriptBody.length < 20) continue;

        for (var si = 0; si < secretPatterns.length; si++) {
            var ssp = secretPatterns[si];
            ssp.pattern.lastIndex = 0;
            if (ssp.pattern.exec(scriptBody)) {
                scriptSecrets++;
            }
        }
    }

    if (scriptSecrets > 0) {
        callbacks.printOutput("[TruffleHog] Found " + scriptSecrets + " secret pattern(s) in inline <script> tags");
    }

    if (totalFindings === 0) {
        callbacks.printOutput("[TruffleHog] No secrets found at " + targetURL);
    } else {
        callbacks.printOutput("[TruffleHog] === Hunt complete: " + totalFindings + " finding(s) at " + targetURL + " ===");
    }
});

callbacks.printOutput("[TruffleHog] Extension loaded — passive scanning + 1 active context menu action (" + secretPatterns.length + " patterns + entropy analysis)");
