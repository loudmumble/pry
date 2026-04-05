// CORS Additional — Advanced CORS misconfiguration detection + active testing
// Passive: Detects null origin, regex bypass, subdomain wildcards, credential+wildcard.
// Active: Sends requests with various Origin headers to test CORS configuration.

registerExtenderCallbacks({
    extensionName: "CORS Additional",
    extensionDescription: "Detects and actively tests CORS misconfigurations including null origin, regex bypass, and credential leakage",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

function getHeader(headers, name) {
    if (!headers) return null;
    var keys = Object.keys(headers);
    var lower = name.toLowerCase();
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lower) {
            return headers[keys[i]];
        }
    }
    return null;
}

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#:]+)/i.exec(url);
    return match ? match[1] : "";
}

function getScheme(url) {
    var match = /^(https?):\/\//i.exec(url);
    return match ? match[1] : "https";
}

// ========== PASSIVE DETECTION ==========

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.headers) return [];
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");
        var acam = getHeader(resp.headers, "Access-Control-Allow-Methods");
        var acah = getHeader(resp.headers, "Access-Control-Allow-Headers");
        var acma = getHeader(resp.headers, "Access-Control-Max-Age");
        var reqOrigin = getHeader(req.headers, "Origin");

        if (!acao) return [];

        // Check for null origin acceptance
        if (acao.toLowerCase() === "null") {
            issues.push({
                name: "CORS Null Origin Accepted",
                detail: "The server at " + url + " accepts 'null' as a valid origin (Access-Control-Allow-Origin: null). " +
                    "Sandboxed iframes, data: URIs, and local files send Origin: null, allowing attackers " +
                    "to craft requests from these contexts to steal data." +
                    (acac && acac.toLowerCase() === "true" ? " Combined with Access-Control-Allow-Credentials: true, this is critically exploitable." : ""),
                severity: "high",
                confidence: "certain",
                remediation: "Never allow 'null' as a valid origin. Implement a strict whitelist of allowed origins.",
                url: url
            });
        }

        // Check for wildcard with credentials
        if (acao === "*" && acac && acac.toLowerCase() === "true") {
            issues.push({
                name: "CORS Wildcard with Credentials",
                detail: "The server at " + url + " sets Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. " +
                    "While browsers block this combination, some implementations may incorrectly handle it.",
                severity: "high",
                confidence: "firm",
                remediation: "Do not use wildcard (*) origin with credentials. Implement origin validation with a whitelist.",
                url: url
            });
        }

        // Check for origin reflection
        if (reqOrigin && acao === reqOrigin && acac && acac.toLowerCase() === "true") {
            var host = getHost(url);
            issues.push({
                name: "CORS Origin Reflection with Credentials",
                detail: "The server at " + url + " reflects the request Origin header (" + reqOrigin + ") in " +
                    "Access-Control-Allow-Origin with credentials enabled. " +
                    "Use 'Test CORS Configuration' to verify if malicious origins are accepted.",
                severity: "medium",
                confidence: "tentative",
                remediation: "Implement strict origin validation using exact string matching against a whitelist of allowed origins.",
                url: url
            });
        }

        // Check for subdomain wildcard patterns
        if (acao && acao !== "*") {
            var acaoLower = acao.toLowerCase();
            if (acaoLower.indexOf("*") !== -1 && acaoLower !== "*") {
                issues.push({
                    name: "CORS Subdomain Wildcard Pattern",
                    detail: "The Access-Control-Allow-Origin header at " + url + " contains a wildcard subdomain pattern: " +
                        acao + ". If any subdomain is compromised, the CORS policy is bypassed.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Avoid wildcard subdomain patterns. Use explicit origin whitelisting.",
                    url: url
                });
            }
        }

        // Check for overly long Access-Control-Max-Age
        if (acma) {
            var maxAge = parseInt(acma, 10);
            if (maxAge > 86400) {
                issues.push({
                    name: "CORS Pre-flight Cache Long Duration",
                    detail: "Access-Control-Max-Age at " + url + " is set to " + acma + " seconds (" +
                        Math.floor(maxAge / 3600) + " hours). Long durations can be exploited for cache poisoning.",
                    severity: "medium",
                    confidence: "tentative",
                    remediation: "Set Access-Control-Max-Age to a reasonable value (3600 seconds / 1 hour max recommended).",
                    url: url
                });
            }
        }

        // Check for dangerous allowed methods
        if (acam) {
            var dangerousMethods = [];
            var methods = acam.toUpperCase().split(",");
            for (var m = 0; m < methods.length; m++) {
                var method = methods[m].replace(/^\s+/, "").replace(/\s+$/, "");
                if (method === "PUT" || method === "DELETE" || method === "PATCH") {
                    dangerousMethods.push(method);
                }
            }
            if (dangerousMethods.length > 0 && acao !== "*") {
                issues.push({
                    name: "CORS Allows Dangerous Methods",
                    detail: "CORS policy at " + url + " allows dangerous HTTP methods: " + dangerousMethods.join(", ") + ".",
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Only allow the minimum required HTTP methods in Access-Control-Allow-Methods.",
                    url: url
                });
            }
        }

        // Check for overly permissive allowed headers
        if (acah) {
            var sensitiveAllowed = [];
            var allowedHeaders = acah.toLowerCase().split(",");
            var sensitiveHeaderNames = ["authorization", "cookie", "x-csrf-token", "x-api-key"];
            for (var ah = 0; ah < allowedHeaders.length; ah++) {
                var hdr = allowedHeaders[ah].replace(/^\s+/, "").replace(/\s+$/, "");
                for (var sh = 0; sh < sensitiveHeaderNames.length; sh++) {
                    if (hdr === sensitiveHeaderNames[sh]) {
                        sensitiveAllowed.push(hdr);
                    }
                }
            }
            if (sensitiveAllowed.length > 0) {
                issues.push({
                    name: "CORS Allows Sensitive Headers",
                    detail: "CORS policy at " + url + " allows sensitive headers in cross-origin requests: " +
                        sensitiveAllowed.join(", ") + ". This could facilitate cross-origin credential theft.",
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Restrict Access-Control-Allow-Headers to only the headers actually needed.",
                    url: url
                });
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[CORS Additional] Found " + issues.length + " CORS finding(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test CORS Configuration", "test-cors");
callbacks.registerContextMenuHandler("test-cors", function(targetURL, requestData) {
    callbacks.printOutput("\n[CORS Additional] === Testing CORS Configuration at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var scheme = getScheme(targetURL);
    var findings = [];
    var vulnerable = [];

    if (!host) {
        callbacks.printOutput("[CORS Additional] ERROR: Could not determine host from URL.");
        return null;
    }

    // Build test origins
    var testOrigins = [
        { origin: "null", desc: "Null origin (iframes, data: URIs)" },
        { origin: "https://evil.com", desc: "Arbitrary external domain" },
        { origin: "https://attacker.com", desc: "Another arbitrary domain" },
        { origin: scheme + "://" + host + ".attacker.com", desc: "Target as subdomain of attacker" },
        { origin: scheme + "://attacker-" + host, desc: "Prefix injection" },
        { origin: scheme + "://attacker.com/?" + host, desc: "Target in path/query" },
        { origin: scheme + "://" + host.replace(".", "x"), desc: "Regex dot bypass" },
        { origin: scheme + "://sub." + host, desc: "Subdomain of target" },
        { origin: scheme + "://www." + host, desc: "www subdomain of target" },
        { origin: "http://" + host, desc: "HTTP downgrade (target is HTTPS)" }
    ];

    // Get baseline without Origin header
    var baseHeaders = {};
    var hKeys = Object.keys(originalHeaders);
    for (var k = 0; k < hKeys.length; k++) {
        if (hKeys[k].toLowerCase() !== "origin") {
            baseHeaders[hKeys[k]] = originalHeaders[hKeys[k]];
        }
    }

    callbacks.printOutput("[CORS Additional] Testing " + testOrigins.length + " origin values...");

    for (var t = 0; t < testOrigins.length; t++) {
        var test = testOrigins[t];
        var testHeaders = {};
        var bKeys = Object.keys(baseHeaders);
        for (var bk = 0; bk < bKeys.length; bk++) {
            testHeaders[bKeys[bk]] = baseHeaders[bKeys[bk]];
        }
        testHeaders["Origin"] = test.origin;

        var resp = helpers.makeHttpRequest("GET", targetURL, testHeaders, "");
        if (!resp || !resp.status) continue;

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");
        var credEnabled = acac && acac.toLowerCase() === "true";

        if (!acao) {
            callbacks.printOutput("[CORS Additional] Origin '" + test.origin + "': No ACAO header in response");
            continue;
        }

        var originReflected = acao === test.origin || acao.toLowerCase() === test.origin.toLowerCase();
        var isWildcard = acao === "*";

        if (originReflected) {
            var severity = credEnabled ? "high" : "medium";
            callbacks.printOutput("[CORS Additional] FINDING: Origin '" + test.origin + "' REFLECTED" +
                (credEnabled ? " WITH credentials" : "") + " (" + test.desc + ")");
            vulnerable.push({
                origin: test.origin,
                desc: test.desc,
                acao: acao,
                credentials: credEnabled,
                severity: severity
            });
        } else if (isWildcard) {
            callbacks.printOutput("[CORS Additional] Origin '" + test.origin + "': Wildcard (*) response" +
                (credEnabled ? " WITH credentials (browser will block, but still misconfigured)" : ""));
            if (credEnabled) {
                vulnerable.push({
                    origin: test.origin,
                    desc: test.desc + " (wildcard + credentials)",
                    acao: "*",
                    credentials: true,
                    severity: "high"
                });
            }
        } else {
            callbacks.printOutput("[CORS Additional] Origin '" + test.origin + "': ACAO=" + acao + " (not reflected)");
        }
    }

    // Also test preflight
    callbacks.printOutput("[CORS Additional] Testing preflight (OPTIONS) request...");
    var preflightHeaders = {};
    var pfKeys = Object.keys(baseHeaders);
    for (var pfk = 0; pfk < pfKeys.length; pfk++) {
        preflightHeaders[pfKeys[pfk]] = baseHeaders[pfKeys[pfk]];
    }
    preflightHeaders["Origin"] = "https://attacker.com";
    preflightHeaders["Access-Control-Request-Method"] = "PUT";
    preflightHeaders["Access-Control-Request-Headers"] = "Authorization, X-Custom-Header";

    var pfResp = helpers.makeHttpRequest("OPTIONS", targetURL, preflightHeaders, "");
    if (pfResp && pfResp.status) {
        var pfAcao = getHeader(pfResp.headers, "Access-Control-Allow-Origin");
        var pfAcam = getHeader(pfResp.headers, "Access-Control-Allow-Methods");
        var pfAcah = getHeader(pfResp.headers, "Access-Control-Allow-Headers");
        callbacks.printOutput("[CORS Additional] Preflight response: HTTP " + pfResp.status +
            " ACAO=" + (pfAcao || "none") +
            " Methods=" + (pfAcam || "none") +
            " Headers=" + (pfAcah || "none"));

        if (pfAcao === "https://attacker.com") {
            vulnerable.push({
                origin: "https://attacker.com",
                desc: "Preflight for attacker.com with PUT + Authorization",
                acao: pfAcao,
                credentials: false,
                severity: "high"
            });
        }
    }

    // Report findings
    if (vulnerable.length > 0) {
        var details = [];
        for (var v = 0; v < vulnerable.length; v++) {
            var vf = vulnerable[v];
            details.push("  Origin: " + vf.origin + " => ACAO: " + vf.acao +
                (vf.credentials ? " + Credentials:true" : "") + " (" + vf.desc + ")");
        }

        var highCount = 0;
        for (var vc = 0; vc < vulnerable.length; vc++) {
            if (vulnerable[vc].severity === "high") highCount++;
        }

        helpers.reportFinding(
            "CORS Misconfiguration: " + vulnerable.length + " Insecure Origin(s) Accepted",
            highCount > 0 ? "high" : "medium",
            "The server at " + targetURL + " accepts " + vulnerable.length + " potentially malicious origins:\n\n" +
            details.join("\n") + "\n\n" +
            "This allows attacker-controlled websites to read cross-origin responses" +
            (highCount > 0 ? " including authenticated data (credentials enabled)." : "."),
            targetURL
        );
        findings.push({ name: "CORS misconfiguration", severity: highCount > 0 ? "high" : "medium", url: targetURL });

        callbacks.printOutput("[CORS Additional] RESULTS: " + vulnerable.length + " vulnerable origin(s) found.");
    } else {
        callbacks.printOutput("[CORS Additional] No CORS misconfigurations detected. Origin validation appears correct.");
    }

    callbacks.printOutput("[CORS Additional] === CORS test complete: " + vulnerable.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[CORS Additional] Extension loaded — passive CORS analysis + active origin testing");
