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

function copyHeaders(src) {
    var dst = {};
    var ks = Object.keys(src);
    for (var i = 0; i < ks.length; i++) {
        dst[ks[i]] = src[ks[i]];
    }
    return dst;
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

// ========== NEW: Preflight Bypass ==========

callbacks.addContextMenuItem("CORS Preflight Bypass", "cors-preflight-bypass");
callbacks.registerContextMenuHandler("cors-preflight-bypass", function(targetURL, requestData) {
    callbacks.printOutput("\n[CORS Additional] === Preflight Bypass Test at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var scheme = getScheme(targetURL);
    var findings = 0;

    // Simple requests that do NOT trigger preflight:
    // GET/HEAD/POST with only simple headers (Accept, Accept-Language, Content-Language, Content-Type with form-data/text/urlencoded)
    // If server returns CORS headers for these without preflight, the policy may be bypassable

    var simpleHeaders = copyHeaders(originalHeaders);
    simpleHeaders["Origin"] = "https://evil.com";
    // Remove any non-simple headers
    var nonSimple = ["authorization", "x-csrf-token", "x-api-key", "x-custom-header"];
    var sKeys = Object.keys(simpleHeaders);
    for (var si = 0; si < sKeys.length; si++) {
        for (var ns = 0; ns < nonSimple.length; ns++) {
            if (sKeys[si].toLowerCase() === nonSimple[ns]) {
                delete simpleHeaders[sKeys[si]];
            }
        }
    }

    // Test 1: Simple GET with evil origin (no preflight triggered)
    callbacks.printOutput("[CORS Additional] Sending simple GET with Origin: https://evil.com (no preflight)...");
    var getResp = helpers.makeHttpRequest("GET", targetURL, simpleHeaders, "");
    if (getResp && getResp.headers) {
        var getAcao = getHeader(getResp.headers, "Access-Control-Allow-Origin");
        var getAcac = getHeader(getResp.headers, "Access-Control-Allow-Credentials");
        if (getAcao && (getAcao === "https://evil.com" || getAcao === "*")) {
            callbacks.printOutput("[CORS Additional] FINDING: Simple GET accepted evil origin (ACAO: " + getAcao + ")");
            helpers.reportFinding(
                "CORS Preflight Bypass: Simple GET Allows Evil Origin",
                getAcac && getAcac.toLowerCase() === "true" ? "high" : "medium",
                "The server at " + targetURL + " returns ACAO: " + getAcao + " for a simple GET request with Origin: https://evil.com. " +
                "Since simple GET requests do not trigger a preflight check, any website can read responses cross-origin" +
                (getAcac && getAcac.toLowerCase() === "true" ? " with credentials." : "."),
                targetURL
            );
            findings++;
        }
    }

    // Test 2: Simple POST with form content-type (no preflight)
    var postHeaders = copyHeaders(simpleHeaders);
    postHeaders["Content-Type"] = "application/x-www-form-urlencoded";
    callbacks.printOutput("[CORS Additional] Sending simple POST (form-urlencoded) with evil origin...");
    var postResp = helpers.makeHttpRequest("POST", targetURL, postHeaders, "test=1");
    if (postResp && postResp.headers) {
        var postAcao = getHeader(postResp.headers, "Access-Control-Allow-Origin");
        var postAcac = getHeader(postResp.headers, "Access-Control-Allow-Credentials");
        if (postAcao && (postAcao === "https://evil.com" || postAcao === "*")) {
            callbacks.printOutput("[CORS Additional] FINDING: Simple POST accepted evil origin (ACAO: " + postAcao + ")");
            helpers.reportFinding(
                "CORS Preflight Bypass: Simple POST Allows Evil Origin",
                postAcac && postAcac.toLowerCase() === "true" ? "high" : "medium",
                "The server at " + targetURL + " returns ACAO: " + postAcao + " for a simple POST request with Content-Type: application/x-www-form-urlencoded. " +
                "No preflight is triggered for this combination, so any website can submit forms and read responses cross-origin.",
                targetURL
            );
            findings++;
        }
    }

    // Test 3: POST with text/plain (also simple, no preflight)
    var textHeaders = copyHeaders(simpleHeaders);
    textHeaders["Content-Type"] = "text/plain";
    callbacks.printOutput("[CORS Additional] Sending POST with Content-Type: text/plain...");
    var textResp = helpers.makeHttpRequest("POST", targetURL, textHeaders, '{"action":"test"}');
    if (textResp && textResp.headers) {
        var textAcao = getHeader(textResp.headers, "Access-Control-Allow-Origin");
        if (textAcao && (textAcao === "https://evil.com" || textAcao === "*")) {
            callbacks.printOutput("[CORS Additional] FINDING: text/plain POST accepted (ACAO: " + textAcao + "). Can smuggle JSON in text/plain body.");
            helpers.reportFinding(
                "CORS Preflight Bypass: text/plain POST Allows JSON Smuggling",
                "high",
                "The server at " + targetURL + " accepts POST with Content-Type: text/plain from evil origin and returns ACAO: " + textAcao + ". " +
                "Attackers can send JSON payloads disguised as text/plain to bypass preflight checks.",
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[CORS Additional] No preflight bypass issues found.");
    } else {
        callbacks.printOutput("[CORS Additional] RESULT: " + findings + " preflight bypass issue(s) found.");
    }

    callbacks.printOutput("[CORS Additional] === Preflight bypass test complete ===\n");
    return null;
});

// ========== NEW: Credentialed CORS ==========

callbacks.addContextMenuItem("CORS Credentialed Test", "cors-credentialed");
callbacks.registerContextMenuHandler("cors-credentialed", function(targetURL, requestData) {
    callbacks.printOutput("\n[CORS Additional] === Credentialed CORS Test at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var scheme = getScheme(targetURL);
    var findings = 0;

    var origins = [
        "https://evil.com",
        "null",
        scheme + "://" + host + ".evil.com",
        scheme + "://sub." + host
    ];

    for (var i = 0; i < origins.length; i++) {
        var testHeaders = copyHeaders(originalHeaders);
        testHeaders["Origin"] = origins[i];
        // Cookie header simulates credentials: include behavior
        if (!testHeaders["Cookie"]) {
            testHeaders["Cookie"] = "test=1";
        }

        callbacks.printOutput("[CORS Additional] Testing credentialed request with Origin: " + origins[i]);
        var resp = helpers.makeHttpRequest("GET", targetURL, testHeaders, "");
        if (!resp || !resp.headers) continue;

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");

        if (!acao) continue;

        var reflected = acao === origins[i] || acao.toLowerCase() === origins[i].toLowerCase();
        var credEnabled = acac && acac.toLowerCase() === "true";

        if (reflected && credEnabled) {
            callbacks.printOutput("[CORS Additional] FINDING: Credentialed CORS with " + origins[i] + " (ACAO: " + acao + ", Credentials: true)");
            helpers.reportFinding(
                "CORS Credentialed Access from " + origins[i],
                "high",
                "The server at " + targetURL + " reflects Origin: " + origins[i] + " with Access-Control-Allow-Credentials: true. " +
                "An attacker can use fetch(..., {credentials: 'include'}) from " + origins[i] + " to read authenticated cross-origin responses, " +
                "stealing session data, CSRF tokens, or private user information.",
                targetURL
            );
            findings++;
        } else if (reflected) {
            callbacks.printOutput("[CORS Additional] Origin " + origins[i] + " reflected but credentials NOT enabled.");
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[CORS Additional] No credentialed CORS issues found.");
    } else {
        callbacks.printOutput("[CORS Additional] RESULT: " + findings + " credentialed CORS issue(s).");
    }

    callbacks.printOutput("[CORS Additional] === Credentialed CORS test complete ===\n");
    return null;
});

// ========== NEW: Internal Network CORS Probe ==========

callbacks.addContextMenuItem("CORS Internal Network Probe", "cors-internal-probe");
callbacks.registerContextMenuHandler("cors-internal-probe", function(targetURL, requestData) {
    callbacks.printOutput("\n[CORS Additional] === Internal Network CORS Probe at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var findings = 0;

    var internalOrigins = [
        "http://127.0.0.1",
        "http://localhost",
        "http://10.0.0.1",
        "http://10.0.0.100",
        "http://192.168.1.1",
        "http://192.168.0.1",
        "http://192.168.1.100",
        "http://172.16.0.1",
        "http://169.254.169.254",
        "http://[::1]",
        "http://0.0.0.0",
        "http://internal",
        "http://intranet",
        "http://corp"
    ];

    var baseHeaders = copyHeaders(originalHeaders);
    // Remove existing origin
    var bKeys = Object.keys(baseHeaders);
    for (var bk = 0; bk < bKeys.length; bk++) {
        if (bKeys[bk].toLowerCase() === "origin") {
            delete baseHeaders[bKeys[bk]];
        }
    }

    callbacks.printOutput("[CORS Additional] Testing " + internalOrigins.length + " internal network origins...");

    for (var i = 0; i < internalOrigins.length; i++) {
        var testHeaders = copyHeaders(baseHeaders);
        testHeaders["Origin"] = internalOrigins[i];

        var resp = helpers.makeHttpRequest("GET", targetURL, testHeaders, "");
        if (!resp || !resp.headers) continue;

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");

        if (!acao) continue;

        var reflected = acao === internalOrigins[i] || acao.toLowerCase() === internalOrigins[i].toLowerCase();
        var credEnabled = acac && acac.toLowerCase() === "true";

        if (reflected) {
            callbacks.printOutput("[CORS Additional] FINDING: Internal origin accepted: " + internalOrigins[i] + " (ACAO: " + acao + ", Credentials: " + (credEnabled ? "true" : "false") + ")");
            helpers.reportFinding(
                "CORS Allows Internal Network Origin: " + internalOrigins[i],
                credEnabled ? "high" : "medium",
                "The server at " + targetURL + " reflects Origin: " + internalOrigins[i] + " in Access-Control-Allow-Origin" +
                (credEnabled ? " with credentials enabled" : "") + ". " +
                "If an attacker achieves code execution on the internal network (e.g., via SSRF or XSS on an internal app), " +
                "they can read cross-origin responses from this endpoint.",
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[CORS Additional] No internal network origins accepted.");
    } else {
        callbacks.printOutput("[CORS Additional] RESULT: " + findings + " internal origin(s) accepted.");
    }

    callbacks.printOutput("[CORS Additional] === Internal network CORS probe complete ===\n");
    return null;
});

// ========== NEW: Subdomain Wildcard CORS ==========

callbacks.addContextMenuItem("CORS Subdomain Wildcard Test", "cors-subdomain-wildcard");
callbacks.registerContextMenuHandler("cors-subdomain-wildcard", function(targetURL, requestData) {
    callbacks.printOutput("\n[CORS Additional] === Subdomain Wildcard CORS Test at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var scheme = getScheme(targetURL);
    var findings = 0;

    if (!host) {
        callbacks.printOutput("[CORS Additional] Could not determine host.");
        return null;
    }

    // Generate subdomain test origins
    var parts = host.split(".");
    var domain = parts.length >= 2 ? parts[parts.length - 2] + "." + parts[parts.length - 1] : host;

    var subdomainOrigins = [
        scheme + "://evil." + domain,
        scheme + "://test." + domain,
        scheme + "://staging." + domain,
        scheme + "://dev." + domain,
        scheme + "://admin." + domain,
        scheme + "://api." + domain,
        scheme + "://cdn." + domain,
        scheme + "://xss." + domain,
        scheme + "://a.b.c." + domain,
        scheme + "://anything-here." + domain,
        scheme + "://" + domain + ".evil.com",
        scheme + "://evil" + domain
    ];

    var baseHeaders = copyHeaders(originalHeaders);
    var bKeys = Object.keys(baseHeaders);
    for (var bk = 0; bk < bKeys.length; bk++) {
        if (bKeys[bk].toLowerCase() === "origin") {
            delete baseHeaders[bKeys[bk]];
        }
    }

    callbacks.printOutput("[CORS Additional] Testing " + subdomainOrigins.length + " subdomain origins for " + domain + "...");

    for (var i = 0; i < subdomainOrigins.length; i++) {
        var testHeaders = copyHeaders(baseHeaders);
        testHeaders["Origin"] = subdomainOrigins[i];

        var resp = helpers.makeHttpRequest("GET", targetURL, testHeaders, "");
        if (!resp || !resp.headers) continue;

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");

        if (!acao) continue;

        var reflected = acao === subdomainOrigins[i] || acao.toLowerCase() === subdomainOrigins[i].toLowerCase();
        var credEnabled = acac && acac.toLowerCase() === "true";

        if (reflected) {
            callbacks.printOutput("[CORS Additional] FINDING: Subdomain origin accepted: " + subdomainOrigins[i] + " (Credentials: " + (credEnabled ? "true" : "false") + ")");
            helpers.reportFinding(
                "CORS Subdomain Wildcard: " + subdomainOrigins[i],
                credEnabled ? "high" : "medium",
                "The server at " + targetURL + " reflects Origin: " + subdomainOrigins[i] + " in ACAO" +
                (credEnabled ? " with credentials" : "") + ". " +
                "The CORS configuration appears to use a wildcard pattern for subdomains of " + domain + ". " +
                "If any subdomain is compromised (via XSS, subdomain takeover, etc.), " +
                "an attacker can steal cross-origin data" + (credEnabled ? " including authenticated content." : "."),
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[CORS Additional] No subdomain wildcard CORS issues found.");
    } else {
        callbacks.printOutput("[CORS Additional] RESULT: " + findings + " subdomain origin(s) accepted.");
    }

    callbacks.printOutput("[CORS Additional] === Subdomain wildcard test complete ===\n");
    return null;
});

callbacks.printOutput("[CORS Additional] Extension loaded — passive CORS analysis + 5 active tests (config, preflight bypass, credentialed, internal network, subdomain wildcard)");
