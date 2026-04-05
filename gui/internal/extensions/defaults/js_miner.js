// JS Miner — Active + Passive JavaScript analysis for secrets and endpoints
// Passive: Analyzes JavaScript response bodies as they pass through the proxy.
// Active: Context menu actions fetch URLs and scan for secrets, endpoints, credentials.

registerExtenderCallbacks({
    extensionName: "JS Miner",
    extensionDescription: "Analyzes JavaScript responses for API endpoints, hardcoded secrets, cloud credentials, and sensitive data",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

function getContentType(headers) {
    if (!headers) return "";
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            return headers[keys[i]].toLowerCase();
        }
    }
    return "";
}

var endpointPatterns = [
    { name: "API Path", pattern: /["'](\/api\/[a-zA-Z0-9_\/\-\.]+)["']/g },
    { name: "Versioned API", pattern: /["'](\/v[1-9][a-zA-Z0-9_\/\-\.]+)["']/g },
    { name: "GraphQL Endpoint", pattern: /["'](\/graphql[a-zA-Z0-9_\/\-\.]*)["']/g },
    { name: "REST Endpoint", pattern: /["'](\/rest\/[a-zA-Z0-9_\/\-\.]+)["']/g },
    { name: "Admin Path", pattern: /["'](\/admin[a-zA-Z0-9_\/\-\.]*)["']/g },
    { name: "Internal Path", pattern: /["'](\/internal\/[a-zA-Z0-9_\/\-\.]+)["']/g },
    { name: "WebSocket URL", pattern: /["'](wss?:\/\/[^"'\s]+)["']/g },
    { name: "Fetch URL", pattern: /fetch\s*\(\s*["']([^"']+)["']/g },
    { name: "Axios URL", pattern: /axios\.(?:get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']/g },
    { name: "XHR URL", pattern: /\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["']([^"']+)["']/g }
];

var secretPatterns = [
    { name: "Generic API Key", pattern: /['"]?(?:api[_-]?key|apikey|api[_-]?secret)['"]?\s*[:=]\s*['"]([a-zA-Z0-9_\-]{16,64})['"]/gi, severity: "high" },
    { name: "Generic Token", pattern: /['"]?(?:token|access[_-]?token|auth[_-]?token)['"]?\s*[:=]\s*['"]([a-zA-Z0-9_\-\.]{16,200})['"]/gi, severity: "high" },
    { name: "Generic Password", pattern: /['"]?(?:password|passwd|pwd|secret)['"]?\s*[:=]\s*['"]([^'"]{4,64})['"]/gi, severity: "high" },
    { name: "Authorization Header", pattern: /['"](?:Authorization|Bearer)\s+([a-zA-Z0-9_\-\.=]+)['"]/gi, severity: "high" },
    { name: "Private Key", pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g, severity: "high" },
    { name: "JWT Token", pattern: /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, severity: "high" }
];

var cloudPatterns = [
    { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/g, severity: "high" },
    { name: "AWS Secret Key", pattern: /['"]([a-zA-Z0-9\/+]{40})['"]/g, severity: "medium" },
    { name: "S3 Bucket", pattern: /[a-zA-Z0-9_\-\.]+\.s3\.amazonaws\.com/g, severity: "medium" },
    { name: "S3 Bucket Path", pattern: /s3:\/\/[a-zA-Z0-9_\-\.]+/g, severity: "medium" },
    { name: "GCP Service Account", pattern: /[a-zA-Z0-9_\-]+@[a-zA-Z0-9_\-]+\.iam\.gserviceaccount\.com/g, severity: "high" },
    { name: "Azure Connection", pattern: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[^;]+/g, severity: "high" },
    { name: "Google API Key", pattern: /AIza[0-9A-Za-z_\-]{35}/g, severity: "high" }
];

var infoPatterns = [
    { name: "Internal IP", pattern: /(?:^|[^0-9])((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(?:172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})|(?:192\.168\.\d{1,3}\.\d{1,3}))(?:[^0-9]|$)/g, severity: "low" },
    { name: "Internal Hostname", pattern: /['"]([a-zA-Z0-9_\-]+\.(?:internal|local|corp|intranet|dev|staging|test)(?:\.[a-zA-Z]+)?)["']/gi, severity: "low" },
    { name: "Email Address", pattern: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g, severity: "info" }
];

var credentialPatterns = [
    { name: "password= assignment", pattern: /(?:password|passwd|pwd)\s*=\s*["']([^"']{2,64})["']/gi, severity: "high" },
    { name: "secret= assignment", pattern: /(?:secret|client_secret|app_secret)\s*=\s*["']([^"']{2,64})["']/gi, severity: "high" },
    { name: "key= assignment", pattern: /(?:api_key|apikey|private_key|secret_key)\s*=\s*["']([^"']{2,64})["']/gi, severity: "high" },
    { name: "Basic Auth", pattern: /[Bb]asic\s+[A-Za-z0-9+\/=]{10,}/g, severity: "high" },
    { name: "Bearer Token", pattern: /[Bb]earer\s+[a-zA-Z0-9_\-\.=]{20,}/g, severity: "high" }
];

function findMatches(body, patterns) {
    var results = [];
    for (var i = 0; i < patterns.length; i++) {
        var p = patterns[i];
        var regex = p.pattern;
        regex.lastIndex = 0;
        var match;
        var found = {};
        var count = 0;
        while ((match = regex.exec(body)) !== null && count < 10) {
            var value = match[1] || match[0];
            if (value.length > 200) value = value.substring(0, 200);
            if (!found[value]) {
                found[value] = true;
                count++;
            }
        }
        var uniqueValues = Object.keys(found);
        if (uniqueValues.length > 0) {
            results.push({
                name: p.name,
                values: uniqueValues,
                severity: p.severity || "info"
            });
        }
    }
    return results;
}

function maskSecret(val) {
    if (val.length > 8) {
        return val.substring(0, 4) + "..." + val.substring(val.length - 4);
    }
    return val.substring(0, 2) + "...";
}

// --- Passive scanner (unchanged logic) ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var contentType = getContentType(resp.headers);
        var body = resp.body;
        var isJS = contentType.indexOf("javascript") !== -1;
        var hasScript = body.indexOf("<script") !== -1;

        if (!isJS && !hasScript && contentType.indexOf("json") === -1) return [];

        var issues = [];
        var url = req.url;

        var endpoints = findMatches(body, endpointPatterns);
        if (endpoints.length > 0) {
            var allEndpoints = [];
            for (var i = 0; i < endpoints.length; i++) {
                for (var j = 0; j < endpoints[i].values.length; j++) {
                    allEndpoints.push(endpoints[i].values[j]);
                }
            }
            issues.push({
                name: "JS Miner: " + allEndpoints.length + " API endpoints discovered",
                detail: "Found API endpoints in JavaScript at " + url + ":\n" + allEndpoints.join("\n"),
                severity: "info",
                confidence: "certain",
                remediation: "Review discovered API endpoints for unauthorized access and proper authentication.",
                url: url
            });
        }

        var secrets = findMatches(body, secretPatterns);
        if (secrets.length > 0) {
            for (var s = 0; s < secrets.length; s++) {
                var masked = [];
                for (var v = 0; v < secrets[s].values.length; v++) {
                    masked.push(maskSecret(secrets[s].values[v]));
                }
                issues.push({
                    name: "JS Miner: Hardcoded " + secrets[s].name,
                    detail: "Found potential " + secrets[s].name + " in JavaScript at " + url + ": " + masked.join(", "),
                    severity: secrets[s].severity,
                    confidence: "tentative",
                    remediation: "Remove hardcoded secrets from client-side JavaScript. Use server-side environment variables instead.",
                    url: url
                });
            }
        }

        var cloud = findMatches(body, cloudPatterns);
        if (cloud.length > 0) {
            for (var c = 0; c < cloud.length; c++) {
                issues.push({
                    name: "JS Miner: Cloud Credential — " + cloud[c].name,
                    detail: "Found " + cloud[c].name + " pattern in JavaScript at " + url + ": " + cloud[c].values.join(", "),
                    severity: cloud[c].severity,
                    confidence: "tentative",
                    remediation: "Remove cloud credentials from client-side code. Rotate any exposed keys immediately.",
                    url: url
                });
            }
        }

        var info = findMatches(body, infoPatterns);
        if (info.length > 0) {
            for (var n = 0; n < info.length; n++) {
                issues.push({
                    name: "JS Miner: " + info[n].name + " Exposure",
                    detail: "Found " + info[n].name + " references in JavaScript at " + url + ": " + info[n].values.join(", "),
                    severity: info[n].severity,
                    confidence: "tentative",
                    remediation: "Review exposed " + info[n].name + " data for information disclosure risks.",
                    url: url
                });
            }
        }

        return issues;
    }
});

// --- Active context menu handlers ---

callbacks.addContextMenuItem("Mine JavaScript for Secrets", "mine-secrets");
callbacks.registerContextMenuHandler("mine-secrets", function(targetURL, requestData) {
    callbacks.printOutput("[JS Miner] Fetching " + targetURL + " to mine for secrets...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[JS Miner] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var totalFindings = 0;

    // Scan secrets
    var secrets = findMatches(body, secretPatterns);
    for (var i = 0; i < secrets.length; i++) {
        for (var j = 0; j < secrets[i].values.length; j++) {
            totalFindings++;
            var maskedVal = maskSecret(secrets[i].values[j]);
            callbacks.printOutput("[JS Miner] SECRET: " + secrets[i].name + " = " + maskedVal);
            helpers.createIssue(
                "JS Miner: " + secrets[i].name,
                secrets[i].severity,
                "Found " + secrets[i].name + " in response from " + targetURL + ": " + maskedVal,
                targetURL
            );
        }
    }

    // Scan cloud credentials
    var cloud = findMatches(body, cloudPatterns);
    for (var ci = 0; ci < cloud.length; ci++) {
        for (var cj = 0; cj < cloud[ci].values.length; cj++) {
            totalFindings++;
            callbacks.printOutput("[JS Miner] CLOUD: " + cloud[ci].name + " = " + cloud[ci].values[cj]);
            helpers.createIssue(
                "JS Miner: " + cloud[ci].name,
                cloud[ci].severity,
                "Found " + cloud[ci].name + " in response from " + targetURL + ": " + cloud[ci].values[cj],
                targetURL
            );
        }
    }

    // Scan info patterns
    var info = findMatches(body, infoPatterns);
    for (var ni = 0; ni < info.length; ni++) {
        totalFindings += info[ni].values.length;
        callbacks.printOutput("[JS Miner] INFO: " + info[ni].name + " — " + info[ni].values.join(", "));
    }

    if (totalFindings === 0) {
        callbacks.printOutput("[JS Miner] No secrets found at " + targetURL);
    } else {
        callbacks.printOutput("[JS Miner] Mining complete: " + totalFindings + " finding(s) at " + targetURL);
    }
});

callbacks.addContextMenuItem("Extract API Endpoints from JS", "extract-endpoints");
callbacks.registerContextMenuHandler("extract-endpoints", function(targetURL, requestData) {
    callbacks.printOutput("[JS Miner] Fetching " + targetURL + " to extract API endpoints...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var endpoints = findMatches(body, endpointPatterns);
    var allEndpoints = [];
    for (var i = 0; i < endpoints.length; i++) {
        for (var j = 0; j < endpoints[i].values.length; j++) {
            allEndpoints.push("[" + endpoints[i].name + "] " + endpoints[i].values[j]);
        }
    }

    if (allEndpoints.length === 0) {
        callbacks.printOutput("[JS Miner] No API endpoints found in " + targetURL);
        return;
    }

    callbacks.printOutput("[JS Miner] === " + allEndpoints.length + " API Endpoints from " + targetURL + " ===");
    for (var k = 0; k < allEndpoints.length; k++) {
        callbacks.printOutput("[JS Miner]   " + allEndpoints[k]);
    }
    callbacks.printOutput("[JS Miner] === End of endpoint list ===");
});

callbacks.addContextMenuItem("Find Hardcoded Credentials", "find-creds");
callbacks.registerContextMenuHandler("find-creds", function(targetURL, requestData) {
    callbacks.printOutput("[JS Miner] Fetching " + targetURL + " to find hardcoded credentials...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var creds = findMatches(body, credentialPatterns);
    var totalCreds = 0;

    for (var i = 0; i < creds.length; i++) {
        for (var j = 0; j < creds[i].values.length; j++) {
            totalCreds++;
            var maskedVal = maskSecret(creds[i].values[j]);
            callbacks.printOutput("[JS Miner] CREDENTIAL: " + creds[i].name + " = " + maskedVal);
            helpers.createIssue(
                "Hardcoded Credential: " + creds[i].name,
                creds[i].severity,
                "Found hardcoded credential (" + creds[i].name + ") at " + targetURL + ": " + maskedVal,
                targetURL
            );
        }
    }

    // Also check for common credential patterns in variable assignments
    var assignPatterns = [
        { name: "Variable password", pattern: /(?:var|let|const)\s+\w*(?:pass|pwd|password)\w*\s*=\s*["']([^"']+)["']/gi },
        { name: "Object password", pattern: /(?:pass|pwd|password)\s*:\s*["']([^"']+)["']/gi },
        { name: "Variable secret", pattern: /(?:var|let|const)\s+\w*secret\w*\s*=\s*["']([^"']+)["']/gi },
        { name: "Object secret", pattern: /(?:secret|apiSecret)\s*:\s*["']([^"']+)["']/gi }
    ];
    var extraCreds = findMatches(body, assignPatterns);
    for (var ei = 0; ei < extraCreds.length; ei++) {
        for (var ej = 0; ej < extraCreds[ei].values.length; ej++) {
            totalCreds++;
            var extraMasked = maskSecret(extraCreds[ei].values[ej]);
            callbacks.printOutput("[JS Miner] CREDENTIAL: " + extraCreds[ei].name + " = " + extraMasked);
            helpers.createIssue(
                "Hardcoded Credential: " + extraCreds[ei].name,
                "high",
                "Found hardcoded credential (" + extraCreds[ei].name + ") at " + targetURL + ": " + extraMasked,
                targetURL
            );
        }
    }

    if (totalCreds === 0) {
        callbacks.printOutput("[JS Miner] No hardcoded credentials found at " + targetURL);
    } else {
        callbacks.printOutput("[JS Miner] Credential scan complete: " + totalCreds + " finding(s) at " + targetURL);
    }
});

callbacks.printOutput("[JS Miner] Extension loaded — passive analysis + 3 active context menu actions");
