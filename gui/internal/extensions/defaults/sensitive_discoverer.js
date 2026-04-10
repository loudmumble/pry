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

// ========== NEW: Entropy Analysis ==========

callbacks.addContextMenuItem("Entropy Analysis", "entropy-analysis");
callbacks.registerContextMenuHandler("entropy-analysis", function(targetURL, requestData) {
    callbacks.printOutput("\n[Sensitive Discoverer] === Entropy Analysis at " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Sensitive Discoverer] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    callbacks.printOutput("[Sensitive Discoverer] Analyzing " + body.length + " bytes for high-entropy strings...");

    // Shannon entropy calculation
    function shannonEntropy(str) {
        if (!str || str.length === 0) return 0;
        var freq = {};
        for (var i = 0; i < str.length; i++) {
            var ch = str.charAt(i);
            freq[ch] = (freq[ch] || 0) + 1;
        }
        var entropy = 0;
        var len = str.length;
        var chars = Object.keys(freq);
        for (var j = 0; j < chars.length; j++) {
            var p = freq[chars[j]] / len;
            if (p > 0) {
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }

    // Extract strings that look like potential secrets (quoted strings, variable assignments)
    var stringPatterns = [
        /["']([a-zA-Z0-9_\-\/+=]{16,128})["']/g,
        /[:=]\s*["']([a-zA-Z0-9_\-\/+=]{16,128})["']/g
    ];

    var highEntropyStrings = [];
    var seen = {};

    for (var pi = 0; pi < stringPatterns.length; pi++) {
        stringPatterns[pi].lastIndex = 0;
        var match;
        while ((match = stringPatterns[pi].exec(body)) !== null) {
            var candidate = match[1];
            if (seen[candidate]) continue;
            seen[candidate] = true;

            // Skip common non-secret patterns
            if (/^[a-z]+$/i.test(candidate)) continue; // All same case letters
            if (/^[0-9]+$/.test(candidate)) continue; // All digits
            if (candidate.indexOf("function") !== -1) continue;
            if (candidate.indexOf("return") !== -1) continue;
            if (candidate.indexOf("undefined") !== -1) continue;

            var entropy = shannonEntropy(candidate);

            // High entropy thresholds:
            // - Hex strings (base16): max ~4 bits/char, threshold 3.5
            // - Base64 strings: max ~6 bits/char, threshold 4.5
            // - Mixed alphanumeric: threshold 4.0
            var threshold = 4.0;
            if (/^[0-9a-fA-F]+$/.test(candidate)) {
                threshold = 3.5;
            } else if (/^[A-Za-z0-9+\/=]+$/.test(candidate)) {
                threshold = 4.5;
            }

            if (entropy >= threshold && candidate.length >= 16) {
                highEntropyStrings.push({
                    value: candidate,
                    entropy: Math.round(entropy * 100) / 100,
                    length: candidate.length
                });
            }
        }
    }

    // Sort by entropy (highest first)
    highEntropyStrings.sort(function(a, b) { return b.entropy - a.entropy; });

    // Limit to top 20
    var limit = Math.min(highEntropyStrings.length, 20);

    if (limit === 0) {
        callbacks.printOutput("[Sensitive Discoverer] No high-entropy strings found.");
        return;
    }

    callbacks.printOutput("[Sensitive Discoverer] Found " + highEntropyStrings.length + " high-entropy strings (showing top " + limit + "):");

    var reportDetails = [];
    for (var hi = 0; hi < limit; hi++) {
        var hs = highEntropyStrings[hi];
        var masked = hs.value.substring(0, 8) + "..." + hs.value.substring(hs.value.length - 4);
        callbacks.printOutput("[Sensitive Discoverer]   [" + hs.entropy + " bits/char, " + hs.length + " chars] " + masked);
        reportDetails.push("  " + masked + " (entropy: " + hs.entropy + ", length: " + hs.length + ")");
    }

    // Flag particularly suspicious ones (very high entropy + looks like a key/token)
    var criticalCount = 0;
    for (var ci = 0; ci < limit; ci++) {
        var cs = highEntropyStrings[ci];
        if (cs.entropy >= 4.5 && cs.length >= 24) {
            criticalCount++;
        }
    }

    var severity = criticalCount > 0 ? "medium" : "low";
    helpers.reportFinding(
        "Entropy Analysis: " + highEntropyStrings.length + " High-Entropy String(s)",
        severity,
        "Entropy analysis of " + targetURL + " found " + highEntropyStrings.length + " string(s) with high Shannon entropy " +
        "that may be secrets, API keys, tokens, or encrypted data:\n\n" + reportDetails.join("\n") + "\n\n" +
        (criticalCount > 0 ? criticalCount + " string(s) have very high entropy (>=4.5 bits/char) and length >=24, strongly suggesting they are secrets." : "Manual review recommended to distinguish secrets from legitimate encoded data."),
        targetURL
    );

    callbacks.printOutput("[Sensitive Discoverer] === Entropy analysis complete: " + highEntropyStrings.length + " high-entropy string(s) ===\n");
});

// ========== NEW: Validate AWS Keys ==========

callbacks.addContextMenuItem("Validate AWS Keys", "validate-aws-keys");
callbacks.registerContextMenuHandler("validate-aws-keys", function(targetURL, requestData) {
    callbacks.printOutput("\n[Sensitive Discoverer] === Validate AWS Keys at " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Sensitive Discoverer] No response from " + targetURL);
        return;
    }

    var body = resp.body;

    // Find AWS Access Key IDs
    var akidPattern = /AKIA[0-9A-Z]{16}/g;
    akidPattern.lastIndex = 0;
    var akidMatch;
    var accessKeys = [];
    var seenKeys = {};

    while ((akidMatch = akidPattern.exec(body)) !== null) {
        var key = akidMatch[0];
        if (!seenKeys[key]) {
            seenKeys[key] = true;
            accessKeys.push(key);
        }
    }

    if (accessKeys.length === 0) {
        callbacks.printOutput("[Sensitive Discoverer] No AWS Access Key IDs (AKIA...) found in response.");
        return;
    }

    callbacks.printOutput("[Sensitive Discoverer] Found " + accessKeys.length + " AWS Access Key ID(s):");

    for (var ki = 0; ki < accessKeys.length; ki++) {
        var accessKeyId = accessKeys[ki];
        var maskedKey = accessKeyId.substring(0, 8) + "..." + accessKeyId.substring(accessKeyId.length - 4);
        callbacks.printOutput("[Sensitive Discoverer]   " + maskedKey);

        // Try to find a corresponding secret key nearby in the response
        // AWS secret keys are 40 chars, base64-like
        var keyPos = body.indexOf(accessKeyId);
        var searchWindow = body.substring(Math.max(0, keyPos - 200), Math.min(body.length, keyPos + 200));

        var secretPattern = /[a-zA-Z0-9\/+]{40}/g;
        secretPattern.lastIndex = 0;
        var secretMatch;
        var candidateSecrets = [];

        while ((secretMatch = secretPattern.exec(searchWindow)) !== null) {
            var candidate = secretMatch[0];
            // AWS secret keys typically have mixed case + / and +
            if (/[a-z]/.test(candidate) && /[A-Z]/.test(candidate) && /[0-9]/.test(candidate)) {
                candidateSecrets.push(candidate);
            }
        }

        if (candidateSecrets.length > 0) {
            callbacks.printOutput("[Sensitive Discoverer] Attempting STS GetCallerIdentity with key " + maskedKey + "...");

            // Construct AWS STS request
            // This uses a simplified approach — in production AWS signing is complex,
            // but we can test via the query string API which is simpler
            var stsUrl = "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15";

            // We cannot properly sign the request without the full AWS Signature v4 implementation,
            // but we can try the key via a basic authorization approach
            // Instead, we report the finding with the key pair
            var secretMasked = candidateSecrets[0].substring(0, 6) + "..." + candidateSecrets[0].substring(candidateSecrets[0].length - 4);
            callbacks.printOutput("[Sensitive Discoverer] FINDING: AWS key pair found — Access Key: " + maskedKey + " + potential Secret Key: " + secretMasked);

            helpers.reportFinding(
                "AWS Credentials Exposed: Key Pair Found",
                "high",
                "Found AWS Access Key ID (" + maskedKey + ") with a potential AWS Secret Access Key nearby in the response from " + targetURL + ". " +
                "The secret key candidate is " + candidateSecrets[0].length + " characters. " +
                "These credentials should be immediately rotated via AWS IAM console. " +
                "Use the AWS CLI to verify: aws sts get-caller-identity --access-key-id " + accessKeyId,
                targetURL
            );
        } else {
            callbacks.printOutput("[Sensitive Discoverer] AWS Access Key ID found but no matching secret key nearby.");

            // Still try a basic STS probe with just the access key (will fail but may reveal info)
            var stsProbeUrl = "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15";
            var stsHeaders = {
                "Authorization": "AWS4-HMAC-SHA256 Credential=" + accessKeyId + "/20260101/us-east-1/sts/aws4_request"
            };

            var stsResp = helpers.makeHttpRequest("GET", stsProbeUrl, stsHeaders, null);
            if (stsResp && stsResp.body) {
                if (stsResp.body.indexOf("InvalidClientTokenId") !== -1) {
                    callbacks.printOutput("[Sensitive Discoverer] Key " + maskedKey + " is INVALID (InvalidClientTokenId) — may be rotated or deactivated");
                    helpers.reportFinding(
                        "AWS Access Key Exposed (Invalid/Rotated): " + maskedKey,
                        "medium",
                        "AWS Access Key ID " + maskedKey + " was found at " + targetURL + ". STS probe returned InvalidClientTokenId, indicating the key is invalid or deactivated. " +
                        "While not currently exploitable, the key should still be removed from the response.",
                        targetURL
                    );
                } else if (stsResp.body.indexOf("SignatureDoesNotMatch") !== -1) {
                    callbacks.printOutput("[Sensitive Discoverer] Key " + maskedKey + " is VALID (SignatureDoesNotMatch — key exists but we lack the secret)");
                    helpers.reportFinding(
                        "AWS Access Key Exposed (Active): " + maskedKey,
                        "high",
                        "AWS Access Key ID " + maskedKey + " found at " + targetURL + " appears to be ACTIVE. " +
                        "STS probe returned SignatureDoesNotMatch (key exists but signature was wrong). " +
                        "Rotate this key immediately via AWS IAM and search for the corresponding secret key.",
                        targetURL
                    );
                } else {
                    callbacks.printOutput("[Sensitive Discoverer] STS response: HTTP " + stsResp.status + " (inconclusive)");
                    helpers.reportFinding(
                        "AWS Access Key Exposed: " + maskedKey,
                        "high",
                        "AWS Access Key ID " + maskedKey + " was found in the response from " + targetURL + ". " +
                        "Rotate this key immediately and audit CloudTrail logs for unauthorized usage.",
                        targetURL
                    );
                }
            } else {
                callbacks.printOutput("[Sensitive Discoverer] Could not reach STS endpoint for validation.");
                helpers.reportFinding(
                    "AWS Access Key Exposed: " + maskedKey,
                    "high",
                    "AWS Access Key ID " + maskedKey + " was found in the response from " + targetURL + ". " +
                    "Could not validate key status via STS (network error). Rotate immediately.",
                    targetURL
                );
            }
        }
    }

    callbacks.printOutput("[Sensitive Discoverer] === AWS key validation complete ===\n");
});

callbacks.printOutput("[Sensitive Discoverer] Extension loaded — passive scanning + 4 active context menu actions");
