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

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#:]+)/i.exec(url);
    return match ? match[1] : "";
}

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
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

// ========== NEW: Extract Source Maps ==========

callbacks.addContextMenuItem("Extract Source Maps", "extract-source-maps");
callbacks.registerContextMenuHandler("extract-source-maps", function(targetURL, requestData) {
    callbacks.printOutput("\n[JS Miner] === Extract Source Maps from " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var baseUrl = getBaseUrl(targetURL);

    // Look for sourceMappingURL in JS content
    var sourceMapPattern = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/g;
    sourceMapPattern.lastIndex = 0;
    var match;
    var sourceMapUrls = [];

    while ((match = sourceMapPattern.exec(body)) !== null) {
        sourceMapUrls.push(match[1]);
    }

    // Also check SourceMap header
    if (resp.headers) {
        var smHeader = null;
        var hKeys = Object.keys(resp.headers);
        for (var hi = 0; hi < hKeys.length; hi++) {
            if (hKeys[hi].toLowerCase() === "sourcemap" || hKeys[hi].toLowerCase() === "x-sourcemap") {
                smHeader = resp.headers[hKeys[hi]];
                break;
            }
        }
        if (smHeader) {
            sourceMapUrls.push(smHeader);
        }
    }

    // Also try common source map filename patterns
    if (sourceMapUrls.length === 0) {
        var commonMapUrls = [
            targetURL + ".map",
            targetURL.replace(/\.js$/, ".js.map"),
            targetURL.replace(/\.js$/, ".min.js.map")
        ];
        for (var ci = 0; ci < commonMapUrls.length; ci++) {
            var probeResp = helpers.makeHttpRequest("GET", commonMapUrls[ci], null, null);
            if (probeResp && probeResp.status === 200 && probeResp.body && probeResp.body.indexOf('"sources"') !== -1) {
                sourceMapUrls.push(commonMapUrls[ci]);
                callbacks.printOutput("[JS Miner] Found source map via probe: " + commonMapUrls[ci]);
            }
        }
    }

    if (sourceMapUrls.length === 0) {
        callbacks.printOutput("[JS Miner] No source maps found for " + targetURL);
        return;
    }

    callbacks.printOutput("[JS Miner] Found " + sourceMapUrls.length + " source map reference(s)");

    for (var si = 0; si < sourceMapUrls.length; si++) {
        var smUrl = sourceMapUrls[si];

        // Resolve relative URLs
        if (smUrl.indexOf("http") !== 0) {
            if (smUrl.charAt(0) === "/") {
                smUrl = baseUrl + smUrl;
            } else {
                var lastSlash = targetURL.lastIndexOf("/");
                smUrl = targetURL.substring(0, lastSlash + 1) + smUrl;
            }
        }

        // Skip data: URIs
        if (smUrl.indexOf("data:") === 0) {
            callbacks.printOutput("[JS Miner] Skipping inline data: source map");
            continue;
        }

        callbacks.printOutput("[JS Miner] Fetching source map: " + smUrl);
        var smResp = helpers.makeHttpRequest("GET", smUrl, null, null);

        if (!smResp || !smResp.body) {
            callbacks.printOutput("[JS Miner] Could not fetch source map at " + smUrl);
            continue;
        }

        if (smResp.status !== 200) {
            callbacks.printOutput("[JS Miner] Source map returned HTTP " + smResp.status);
            continue;
        }

        callbacks.printOutput("[JS Miner] Source map retrieved: " + smResp.body.length + " bytes");

        try {
            var sourceMap = JSON.parse(smResp.body);
            var sources = sourceMap.sources || [];

            callbacks.printOutput("[JS Miner] Source files (" + sources.length + "):");
            for (var fi = 0; fi < sources.length && fi < 50; fi++) {
                callbacks.printOutput("[JS Miner]   " + sources[fi]);
            }
            if (sources.length > 50) {
                callbacks.printOutput("[JS Miner]   ... and " + (sources.length - 50) + " more");
            }

            // Check if sourcesContent is included (full source code exposed)
            if (sourceMap.sourcesContent && sourceMap.sourcesContent.length > 0) {
                var nonNullCount = 0;
                for (var sc = 0; sc < sourceMap.sourcesContent.length; sc++) {
                    if (sourceMap.sourcesContent[sc]) nonNullCount++;
                }
                if (nonNullCount > 0) {
                    callbacks.printOutput("[JS Miner] FINDING: Source map contains " + nonNullCount + " source file(s) with FULL SOURCE CODE!");
                    helpers.reportFinding(
                        "Source Map Exposes Full Source Code",
                        "high",
                        "The source map at " + smUrl + " (referenced from " + targetURL + ") contains sourcesContent with " +
                        nonNullCount + " source file(s) out of " + sources.length + " total. " +
                        "The complete original source code is exposed, revealing business logic, API endpoints, secrets, and internal structure.",
                        targetURL
                    );
                }
            }

            helpers.reportFinding(
                "Source Map Accessible: " + sources.length + " Source Files",
                "medium",
                "Source map found at " + smUrl + " (from " + targetURL + ") exposes " + sources.length + " source file paths. " +
                "Source maps should not be deployed to production as they reveal internal file structure and code organization.",
                targetURL
            );

        } catch (e) {
            callbacks.printOutput("[JS Miner] Failed to parse source map JSON");
        }
    }

    callbacks.printOutput("[JS Miner] === Source map extraction complete ===\n");
});

// ========== NEW: Extract Subdomains ==========

callbacks.addContextMenuItem("Extract Subdomains from JS", "extract-subdomains");
callbacks.registerContextMenuHandler("extract-subdomains", function(targetURL, requestData) {
    callbacks.printOutput("\n[JS Miner] === Extract Subdomains from " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var host = getHost(targetURL);

    // Extract the base domain (last two parts)
    var hostParts = host.split(".");
    var baseDomain = "";
    if (hostParts.length >= 2) {
        baseDomain = hostParts[hostParts.length - 2] + "." + hostParts[hostParts.length - 1];
    } else {
        baseDomain = host;
    }

    callbacks.printOutput("[JS Miner] Scanning for subdomains of " + baseDomain + "...");

    // Regex to find subdomains — match *.basedomain patterns in strings
    var escapedDomain = baseDomain.replace(/\./g, "\\.");
    var subdomainRegex = new RegExp("[a-zA-Z0-9_\\-]+(?:\\.[a-zA-Z0-9_\\-]+)*\\." + escapedDomain, "g");
    subdomainRegex.lastIndex = 0;

    var subdomains = {};
    var sdMatch;
    while ((sdMatch = subdomainRegex.exec(body)) !== null) {
        var subdomain = sdMatch[0].toLowerCase();
        if (!subdomains[subdomain]) {
            subdomains[subdomain] = true;
        }
    }

    // Also extract full URLs with different hosts
    var urlRegex = /https?:\/\/([a-zA-Z0-9_\-]+(?:\.[a-zA-Z0-9_\-]+)+)/g;
    urlRegex.lastIndex = 0;
    var urlMatch;
    while ((urlMatch = urlRegex.exec(body)) !== null) {
        var urlHost = urlMatch[1].toLowerCase();
        if (urlHost.indexOf(baseDomain) !== -1 && !subdomains[urlHost]) {
            subdomains[urlHost] = true;
        }
    }

    var subdomainList = Object.keys(subdomains);

    // Sort alphabetically
    subdomainList.sort();

    if (subdomainList.length === 0) {
        callbacks.printOutput("[JS Miner] No subdomains found for " + baseDomain);
        return;
    }

    callbacks.printOutput("[JS Miner] === " + subdomainList.length + " Subdomain(s) found for " + baseDomain + " ===");
    for (var i = 0; i < subdomainList.length; i++) {
        callbacks.printOutput("[JS Miner]   " + subdomainList[i]);
    }

    helpers.reportFinding(
        "JS Miner: " + subdomainList.length + " Subdomain(s) Discovered in JS",
        "info",
        "JavaScript at " + targetURL + " references " + subdomainList.length + " subdomain(s) of " + baseDomain + ":\n" + subdomainList.join("\n") + "\n\nThese subdomains may host additional services, APIs, or internal tools.",
        targetURL
    );

    callbacks.printOutput("[JS Miner] === Subdomain extraction complete ===\n");
});

// ========== NEW: Extract API Specs ==========

callbacks.addContextMenuItem("Extract API Specs from JS", "extract-api-specs");
callbacks.registerContextMenuHandler("extract-api-specs", function(targetURL, requestData) {
    callbacks.printOutput("\n[JS Miner] === Extract API Specs from " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[JS Miner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var baseUrl = getBaseUrl(targetURL);

    // Extract all endpoints with their HTTP methods
    var routePatterns = [
        { pattern: /fetch\s*\(\s*["']([^"']+)["']\s*,\s*\{[^}]*method\s*:\s*["']([A-Z]+)["']/g, type: "fetch" },
        { pattern: /axios\.(get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']/g, type: "axios" },
        { pattern: /\.open\s*\(\s*["']([A-Z]+)["']\s*,\s*["']([^"']+)["']/g, type: "xhr" },
        { pattern: /["'](GET|POST|PUT|DELETE|PATCH)["']\s*,\s*["'](\/[^"']+)["']/g, type: "generic" },
        { pattern: /url\s*:\s*["'](\/[^"']+)["']\s*[,}]/g, type: "config-url" },
        { pattern: /path\s*:\s*["'](\/[^"']+)["']/g, type: "config-path" },
        { pattern: /endpoint\s*:\s*["'](\/[^"']+)["']/g, type: "config-endpoint" }
    ];

    var routes = {};
    for (var ri = 0; ri < routePatterns.length; ri++) {
        var rp = routePatterns[ri];
        rp.pattern.lastIndex = 0;
        var rMatch;

        while ((rMatch = rp.pattern.exec(body)) !== null) {
            var routeMethod = "UNKNOWN";
            var routePath = "";

            if (rp.type === "fetch") {
                routePath = rMatch[1];
                routeMethod = rMatch[2];
            } else if (rp.type === "axios") {
                routeMethod = rMatch[1].toUpperCase();
                routePath = rMatch[2];
            } else if (rp.type === "xhr") {
                routeMethod = rMatch[1];
                routePath = rMatch[2];
            } else if (rp.type === "generic") {
                routeMethod = rMatch[1];
                routePath = rMatch[2];
            } else {
                routePath = rMatch[1];
            }

            // Normalize path — replace path params with placeholders
            var normalizedPath = routePath.replace(/\/[0-9a-f]{8,}/g, "/{id}");
            normalizedPath = normalizedPath.replace(/\/\d+/g, "/{id}");

            var routeKey = routeMethod + " " + normalizedPath;
            if (!routes[routeKey]) {
                routes[routeKey] = { method: routeMethod, path: normalizedPath, original: routePath };
            }
        }
    }

    // Also find standalone API paths
    var pathOnlyPatterns = [
        /["'](\/api\/[a-zA-Z0-9_\/\-\.]+)["']/g,
        /["'](\/v[1-9]\/[a-zA-Z0-9_\/\-\.]+)["']/g,
        /["'](\/rest\/[a-zA-Z0-9_\/\-\.]+)["']/g
    ];

    for (var pi = 0; pi < pathOnlyPatterns.length; pi++) {
        pathOnlyPatterns[pi].lastIndex = 0;
        var pMatch;
        while ((pMatch = pathOnlyPatterns[pi].exec(body)) !== null) {
            var path = pMatch[1];
            var normalPath = path.replace(/\/[0-9a-f]{8,}/g, "/{id}").replace(/\/\d+/g, "/{id}");
            var key = "UNKNOWN " + normalPath;
            if (!routes[key]) {
                routes[key] = { method: "UNKNOWN", path: normalPath, original: path };
            }
        }
    }

    var routeKeys = Object.keys(routes);

    if (routeKeys.length === 0) {
        callbacks.printOutput("[JS Miner] No API routes discovered.");
        return;
    }

    // Group by base path for OpenAPI-like structure
    var pathGroups = {};
    for (var rki = 0; rki < routeKeys.length; rki++) {
        var route = routes[routeKeys[rki]];
        var groupPath = route.path;
        if (!pathGroups[groupPath]) {
            pathGroups[groupPath] = [];
        }
        if (route.method !== "UNKNOWN") {
            pathGroups[groupPath].push(route.method);
        }
    }

    var groupKeys = Object.keys(pathGroups);
    groupKeys.sort();

    callbacks.printOutput("[JS Miner] === Inferred API Spec (" + groupKeys.length + " routes) from " + targetURL + " ===");
    var specOutput = [];
    for (var gi = 0; gi < groupKeys.length; gi++) {
        var methods = pathGroups[groupKeys[gi]];
        var methodStr = methods.length > 0 ? methods.join(", ") : "?";
        var line = "  " + groupKeys[gi] + "  [" + methodStr + "]";
        specOutput.push(line);
        callbacks.printOutput("[JS Miner] " + line);
    }

    helpers.reportFinding(
        "JS Miner: " + groupKeys.length + " API Routes Inferred from JS",
        "info",
        "Analysis of JavaScript at " + targetURL + " revealed " + groupKeys.length + " API routes:\n\n" + specOutput.join("\n") + "\n\nThese routes form an informal API specification that can be used for further testing.",
        targetURL
    );

    callbacks.printOutput("[JS Miner] === API spec extraction complete ===\n");
});

callbacks.printOutput("[JS Miner] Extension loaded — passive analysis + 6 active context menu actions");
