// Sensitive Discoverer — Active + Passive sensitive data detection
// Passive: Scans responses for secrets, credentials, PII as they flow through the proxy.
// Active: Fetches a URL and scans for sensitive data and information disclosure.

registerExtenderCallbacks({
    extensionName: "Sensitive Discoverer",
    extensionDescription: "Comprehensive detection of secrets, credentials, PII, and information disclosure in HTTP responses",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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

var piiPatterns = [
    {
        name: "Email Address",
        pattern: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g,
        severity: "low"
    },
    {
        name: "Phone Number (US)",
        pattern: /(?:\+1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}/g,
        severity: "medium"
    },
    {
        name: "SSN Pattern",
        pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
        severity: "high"
    },
    {
        name: "Credit Card (Visa)",
        pattern: /\b4[0-9]{12}(?:[0-9]{3})?\b/g,
        severity: "high"
    },
    {
        name: "Credit Card (MasterCard)",
        pattern: /\b5[1-5][0-9]{14}\b/g,
        severity: "high"
    },
    {
        name: "Credit Card (Amex)",
        pattern: /\b3[47][0-9]{13}\b/g,
        severity: "high"
    }
];

var infoDisclosurePatterns = [
    {
        name: "Stack Trace (Java)",
        pattern: /at\s+[a-zA-Z0-9_$.]+\([a-zA-Z0-9_]+\.java:\d+\)/g,
        severity: "medium"
    },
    {
        name: "Stack Trace (Python)",
        pattern: /File\s+"[^"]+",\s+line\s+\d+,\s+in\s+\w+/g,
        severity: "medium"
    },
    {
        name: "Stack Trace (.NET)",
        pattern: /at\s+[a-zA-Z0-9_.]+\s+in\s+[a-zA-Z]:\\[^\r\n]+:line\s+\d+/g,
        severity: "medium"
    },
    {
        name: "Stack Trace (PHP)",
        pattern: /(?:Fatal error|Warning|Notice):\s+.+\s+in\s+\/[^\s]+\s+on\s+line\s+\d+/g,
        severity: "medium"
    },
    {
        name: "Stack Trace (Node.js)",
        pattern: /at\s+\w+\s+\((?:\/[^\s:]+|[a-zA-Z]:\\[^\s:]+):\d+:\d+\)/g,
        severity: "medium"
    },
    {
        name: "Debug Information",
        pattern: /(?:DEBUG|TRACE|VERBOSE)\s*[=:]\s*(?:true|1|on|enabled)/gi,
        severity: "medium"
    },
    {
        name: "Server Path Disclosure",
        pattern: /(?:\/(?:home|var|usr|opt|etc|www|srv)\/[a-zA-Z0-9_\-\.\/]{5,})|(?:[A-Z]:\\(?:Users|Windows|Program Files|inetpub|wwwroot)[\\a-zA-Z0-9_\-\.]{5,})/g,
        severity: "medium"
    },
    {
        name: "Version Number",
        pattern: /(?:version|ver|v)\s*[=:]\s*["']?(\d+\.\d+(?:\.\d+)?(?:[-+][a-zA-Z0-9.]+)?)["']?/gi,
        severity: "low"
    },
    {
        name: "SQL Error",
        pattern: /(?:SQL syntax|mysql_|ORA-\d{5}|PostgreSQL.*?ERROR|SQLSTATE\[)/gi,
        severity: "high"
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
                confidence: p.confidence || "tentative",
                remediation: p.remediation || "Review and remove sensitive data from responses.",
                url: url
            });
        }
    }
    return issues;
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

// --- Active context menu handlers ---

callbacks.addContextMenuItem("Scan for Sensitive Data", "scan-sensitive");
callbacks.registerContextMenuHandler("scan-sensitive", function(targetURL, requestData) {
    callbacks.printOutput("[Sensitive Discoverer] Fetching " + targetURL + " to scan for sensitive data...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Sensitive Discoverer] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[Sensitive Discoverer] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var totalFindings = 0;

    // Scan for credentials
    var credIssues = scanPatterns(body, credentialPatterns, targetURL);
    if (credIssues.length > 0) {
        callbacks.printOutput("[Sensitive Discoverer] -- Credentials & Secrets --");
        for (var ci = 0; ci < credIssues.length; ci++) {
            totalFindings++;
            callbacks.printOutput("[Sensitive Discoverer]   " + credIssues[ci].name);
            helpers.createIssue(credIssues[ci].name, credIssues[ci].severity, credIssues[ci].detail, targetURL);
        }
    }

    // Scan for PII
    var piiIssues = scanPatterns(body, piiPatterns, targetURL);
    if (piiIssues.length > 0) {
        callbacks.printOutput("[Sensitive Discoverer] -- PII Data --");
        for (var pi = 0; pi < piiIssues.length; pi++) {
            totalFindings++;
            callbacks.printOutput("[Sensitive Discoverer]   " + piiIssues[pi].name);
            helpers.createIssue(piiIssues[pi].name, piiIssues[pi].severity, piiIssues[pi].detail, targetURL);
        }
    }

    // Scan for internal IPs
    var ipIssues = scanPatterns(body, internalPatterns, targetURL);
    if (ipIssues.length > 0) {
        callbacks.printOutput("[Sensitive Discoverer] -- Internal Network --");
        for (var ii = 0; ii < ipIssues.length; ii++) {
            totalFindings++;
            callbacks.printOutput("[Sensitive Discoverer]   " + ipIssues[ii].name);
        }
    }

    if (totalFindings === 0) {
        callbacks.printOutput("[Sensitive Discoverer] No sensitive data found at " + targetURL);
    } else {
        callbacks.printOutput("[Sensitive Discoverer] === " + totalFindings + " sensitive data finding(s) at " + targetURL + " ===");
    }
});

callbacks.addContextMenuItem("Find Information Disclosure", "find-info-disclosure");
callbacks.registerContextMenuHandler("find-info-disclosure", function(targetURL, requestData) {
    callbacks.printOutput("[Sensitive Discoverer] Fetching " + targetURL + " to check for information disclosure...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Sensitive Discoverer] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[Sensitive Discoverer] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var totalFindings = 0;

    // Scan for info disclosure patterns
    var infoIssues = scanPatterns(body, infoDisclosurePatterns, targetURL);
    if (infoIssues.length > 0) {
        callbacks.printOutput("[Sensitive Discoverer] -- Information Disclosure --");
        for (var i = 0; i < infoIssues.length; i++) {
            totalFindings++;
            callbacks.printOutput("[Sensitive Discoverer]   " + infoIssues[i].name);
            helpers.createIssue(
                infoIssues[i].name,
                infoIssues[i].severity,
                infoIssues[i].detail,
                targetURL
            );
        }
    }

    // Check response headers for info disclosure
    if (resp.headers) {
        var headerKeys = Object.keys(resp.headers);
        var disclosureHeaders = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                                  "X-Runtime", "X-Version", "X-Backend-Server", "X-Debug"];
        for (var h = 0; h < headerKeys.length; h++) {
            for (var d = 0; d < disclosureHeaders.length; d++) {
                if (headerKeys[h].toLowerCase() === disclosureHeaders[d].toLowerCase()) {
                    totalFindings++;
                    callbacks.printOutput("[Sensitive Discoverer]   Header disclosure: " + headerKeys[h] + ": " + resp.headers[headerKeys[h]]);
                    helpers.createIssue(
                        "Information Disclosure: " + headerKeys[h] + " Header",
                        "low",
                        "Response header '" + headerKeys[h] + "' discloses value: " + resp.headers[headerKeys[h]] + " at " + targetURL,
                        targetURL
                    );
                }
            }
        }
    }

    if (totalFindings === 0) {
        callbacks.printOutput("[Sensitive Discoverer] No information disclosure found at " + targetURL);
    } else {
        callbacks.printOutput("[Sensitive Discoverer] === " + totalFindings + " information disclosure finding(s) at " + targetURL + " ===");
    }
});

callbacks.printOutput("[Sensitive Discoverer] Extension loaded — passive scanning + 2 active context menu actions");
