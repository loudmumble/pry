// JS Miner — Passive JavaScript analysis for secrets and endpoints
// Analyzes JavaScript response bodies for API endpoints, hardcoded secrets, and sensitive data.

registerExtenderCallbacks({
    extensionName: "JS Miner",
    extensionDescription: "Analyzes JavaScript responses for API endpoints, hardcoded secrets, cloud credentials, and sensitive data",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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
    { name: "WebSocket URL", pattern: /["'](wss?:\/\/[^"'\s]+)["']/g }
];

var secretPatterns = [
    { name: "Generic API Key", pattern: /['"]?(?:api[_-]?key|apikey|api[_-]?secret)['"]?\s*[:=]\s*['"]([a-zA-Z0-9_\-]{16,64})['"]/gi, severity: "high" },
    { name: "Generic Token", pattern: /['"]?(?:token|access[_-]?token|auth[_-]?token)['"]?\s*[:=]\s*['"]([a-zA-Z0-9_\-\.]{16,200})['"]/gi, severity: "high" },
    { name: "Generic Password", pattern: /['"]?(?:password|passwd|pwd|secret)['"]?\s*[:=]\s*['"]([^'"]{4,64})['"]/gi, severity: "high" },
    { name: "Authorization Header", pattern: /['"](?:Authorization|Bearer)\s+([a-zA-Z0-9_\-\.=]+)['"]/gi, severity: "high" }
];

var cloudPatterns = [
    { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/g, severity: "high" },
    { name: "AWS Secret Key", pattern: /['"]([a-zA-Z0-9\/+]{40})['"]/g, severity: "medium" },
    { name: "S3 Bucket", pattern: /[a-zA-Z0-9_\-\.]+\.s3\.amazonaws\.com/g, severity: "medium" },
    { name: "S3 Bucket Path", pattern: /s3:\/\/[a-zA-Z0-9_\-\.]+/g, severity: "medium" },
    { name: "GCP Service Account", pattern: /[a-zA-Z0-9_\-]+@[a-zA-Z0-9_\-]+\.iam\.gserviceaccount\.com/g, severity: "high" },
    { name: "Azure Connection", pattern: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[^;]+/g, severity: "high" }
];

var infoPatterns = [
    { name: "Internal IP", pattern: /(?:^|[^0-9])((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(?:172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})|(?:192\.168\.\d{1,3}\.\d{1,3}))(?:[^0-9]|$)/g, severity: "low" },
    { name: "Internal Hostname", pattern: /['"]([a-zA-Z0-9_\-]+\.(?:internal|local|corp|intranet|dev|staging|test)(?:\.[a-zA-Z]+)?)["']/gi, severity: "low" },
    { name: "Email Address", pattern: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g, severity: "info" }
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
            callbacks.printOutput("[JS Miner] Found " + allEndpoints.length + " endpoints at " + url);
        }

        var secrets = findMatches(body, secretPatterns);
        if (secrets.length > 0) {
            for (var s = 0; s < secrets.length; s++) {
                var masked = [];
                for (var v = 0; v < secrets[s].values.length; v++) {
                    var val = secrets[s].values[v];
                    if (val.length > 8) {
                        masked.push(val.substring(0, 4) + "..." + val.substring(val.length - 4));
                    } else {
                        masked.push(val.substring(0, 2) + "...");
                    }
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
            callbacks.printOutput("[JS Miner] Found " + secrets.length + " secret pattern(s) at " + url);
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
            callbacks.printOutput("[JS Miner] Found " + cloud.length + " cloud credential pattern(s) at " + url);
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

callbacks.addContextMenuItem("Mine JavaScript for Secrets", "scan");
callbacks.addContextMenuItem("Extract API Endpoints from JS", "extract-endpoints");
callbacks.addContextMenuItem("Find Hardcoded Credentials", "test-creds");
callbacks.printOutput("[JS Miner] Extension loaded — analyzing JavaScript for secrets, endpoints, and sensitive data");
