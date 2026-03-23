// Sensitive Discoverer — Comprehensive secret and credential detection
// Scans responses for API keys, private keys, database URIs, webhook URLs, and tokens.

registerExtenderCallbacks({
    extensionName: "Sensitive Discoverer",
    extensionDescription: "Comprehensive detection of secrets, credentials, API keys, private keys, and sensitive data in HTTP responses",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var credentialPatterns = [
    {
        name: "AWS Access Key ID",
        pattern: /AKIA[0-9A-Z]{16}/g,
        severity: "high",
        confidence: "firm",
        remediation: "Rotate the exposed AWS access key immediately via AWS IAM console. Enable CloudTrail to audit usage."
    },
    {
        name: "RSA Private Key",
        pattern: /-----BEGIN RSA PRIVATE KEY-----/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke and regenerate the exposed private key. Ensure private keys are never included in responses."
    },
    {
        name: "EC Private Key",
        pattern: /-----BEGIN EC PRIVATE KEY-----/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke and regenerate the exposed EC private key immediately."
    },
    {
        name: "DSA Private Key",
        pattern: /-----BEGIN DSA PRIVATE KEY-----/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke and regenerate the exposed DSA private key immediately."
    },
    {
        name: "Generic Private Key",
        pattern: /-----BEGIN PRIVATE KEY-----/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke and regenerate the exposed private key immediately."
    },
    {
        name: "MongoDB Connection String",
        pattern: /mongodb(?:\+srv)?:\/\/[a-zA-Z0-9_\-\.:@%]+\/[a-zA-Z0-9_\-]+/g,
        severity: "high",
        confidence: "firm",
        remediation: "Rotate database credentials and restrict connection string access to server-side only."
    },
    {
        name: "PostgreSQL Connection String",
        pattern: /postgres(?:ql)?:\/\/[a-zA-Z0-9_\-\.:@%]+\/[a-zA-Z0-9_\-]+/g,
        severity: "high",
        confidence: "firm",
        remediation: "Rotate database credentials and restrict connection string access to server-side only."
    },
    {
        name: "MySQL Connection String",
        pattern: /mysql:\/\/[a-zA-Z0-9_\-\.:@%]+\/[a-zA-Z0-9_\-]+/g,
        severity: "high",
        confidence: "firm",
        remediation: "Rotate database credentials and restrict connection string access to server-side only."
    },
    {
        name: "Slack Webhook",
        pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[a-zA-Z0-9]+/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the exposed Slack webhook and create a new one. Webhooks should never be client-accessible."
    },
    {
        name: "Discord Webhook",
        pattern: /https:\/\/(?:canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[a-zA-Z0-9_\-]+/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke the exposed Discord webhook URL and generate a new one."
    },
    {
        name: "Google API Key",
        pattern: /AIza[0-9A-Za-z_\-]{35}/g,
        severity: "high",
        confidence: "firm",
        remediation: "Restrict or revoke the Google API key. Apply API key restrictions in Google Cloud Console."
    },
    {
        name: "Stripe Secret Key",
        pattern: /sk_live_[0-9a-zA-Z]{24,}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Rotate the Stripe secret key immediately via the Stripe dashboard. Never expose secret keys client-side."
    },
    {
        name: "Stripe Publishable Key",
        pattern: /pk_live_[0-9a-zA-Z]{24,}/g,
        severity: "low",
        confidence: "certain",
        remediation: "Publishable keys are meant for client-side use but verify this is intentional."
    },
    {
        name: "Twilio Account SID",
        pattern: /AC[a-f0-9]{32}/g,
        severity: "medium",
        confidence: "firm",
        remediation: "Verify Twilio credentials are not paired with auth tokens in responses. Rotate if auth tokens are also exposed."
    },
    {
        name: "SendGrid API Key",
        pattern: /SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}/g,
        severity: "high",
        confidence: "certain",
        remediation: "Revoke and regenerate the SendGrid API key immediately."
    },
    {
        name: "Bearer Token",
        pattern: /[Bb]earer\s+[a-zA-Z0-9_\-\.=]{20,}/g,
        severity: "medium",
        confidence: "tentative",
        remediation: "Ensure Bearer tokens in responses are intended and not leaking session credentials."
    },
    {
        name: "Basic Auth Credentials",
        pattern: /[Bb]asic\s+[A-Za-z0-9+\/=]{10,}/g,
        severity: "medium",
        confidence: "tentative",
        remediation: "Basic auth credentials should not appear in response bodies. Review for credential leakage."
    }
];

var internalPatterns = [
    {
        name: "Private IP Address (10.x)",
        pattern: /\b10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        confidence: "tentative",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration."
    },
    {
        name: "Private IP Address (172.16-31.x)",
        pattern: /\b172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        confidence: "tentative",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration."
    },
    {
        name: "Private IP Address (192.168.x)",
        pattern: /\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        confidence: "tentative",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration."
    }
];

function scanPatterns(body, patterns, url) {
    var issues = [];
    for (var i = 0; i < patterns.length; i++) {
        var p = patterns[i];
        var regex = p.pattern;
        regex.lastIndex = 0;
        var match;
        var matchValues = [];
        var count = 0;

        while ((match = regex.exec(body)) !== null && count < 5) {
            var value = match[0];
            if (value.length > 100) {
                value = value.substring(0, 100) + "...";
            }
            matchValues.push(value);
            count++;
        }

        if (matchValues.length > 0) {
            var masked = [];
            for (var m = 0; m < matchValues.length; m++) {
                var val = matchValues[m];
                if (p.severity === "high" && val.length > 10) {
                    masked.push(val.substring(0, 6) + "..." + val.substring(val.length - 4));
                } else {
                    masked.push(val);
                }
            }

            issues.push({
                name: "Sensitive Data: " + p.name,
                detail: "Detected " + matchValues.length + " instance(s) of " + p.name + " at " + url + ": " + masked.join(", "),
                severity: p.severity,
                confidence: p.confidence,
                remediation: p.remediation,
                url: url
            });
        }
    }
    return issues;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var body = resp.body;
        if (body.length < 10) return [];

        var url = req.url;
        var issues = [];

        var credIssues = scanPatterns(body, credentialPatterns, url);
        for (var i = 0; i < credIssues.length; i++) {
            issues.push(credIssues[i]);
            callbacks.printOutput("[Sensitive Discoverer] " + credIssues[i].name + " at " + url);
        }

        var internalIssues = scanPatterns(body, internalPatterns, url);
        for (var j = 0; j < internalIssues.length; j++) {
            issues.push(internalIssues[j]);
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Sensitive Discoverer] Found " + issues.length + " sensitive data pattern(s) at " + url);
        }

        return issues;
    }
});

callbacks.addContextMenuItem("Discover Sensitive Information", "scan");
callbacks.addContextMenuItem("Hunt for API Keys", "test-apikeys");
callbacks.addContextMenuItem("Find Internal Paths", "test-paths");
callbacks.printOutput("[Sensitive Discoverer] Extension loaded — scanning for " + (credentialPatterns.length + internalPatterns.length) + " sensitive data patterns");
