// Param Miner — Hidden parameter discovery + active cache poisoning testing
// Passive: Detects hidden headers in requests, suggests candidates, detects cache behavior.
// Active: Mines hidden headers/params by comparing responses, tests cache poisoning.

registerExtenderCallbacks({
    extensionName: "Param Miner",
    extensionDescription: "Discovers hidden parameters by active probing and tests for cache poisoning via unkeyed inputs",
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

var hiddenHeaders = [
    { name: "X-Forwarded-Host", value: "param-miner-test.example.com", desc: "Host header override — cache poisoning or SSRF" },
    { name: "X-Original-URL", value: "/param-miner-probe", desc: "IIS/Nginx URL rewrite bypass" },
    { name: "X-Rewrite-URL", value: "/param-miner-probe", desc: "URL rewrite override" },
    { name: "X-Forwarded-Scheme", value: "nothttps", desc: "Protocol override — redirect loops" },
    { name: "X-Forwarded-Proto", value: "nothttps", desc: "Protocol override — mixed content" },
    { name: "X-Forwarded-Port", value: "1337", desc: "Port override — routing changes" },
    { name: "X-Host", value: "param-miner-test.example.com", desc: "Alternative Host header" },
    { name: "X-Custom-IP-Authorization", value: "127.0.0.1", desc: "IP-based access control bypass" },
    { name: "X-Originating-IP", value: "127.0.0.1", desc: "IP spoofing for ACL bypass" },
    { name: "X-Remote-IP", value: "127.0.0.1", desc: "IP spoofing for ACL bypass" },
    { name: "X-Client-IP", value: "127.0.0.1", desc: "IP spoofing for ACL bypass" },
    { name: "X-Real-IP", value: "127.0.0.1", desc: "IP spoofing for ACL bypass" },
    { name: "X-Forwarded-For", value: "127.0.0.1", desc: "IP chain manipulation" },
    { name: "True-Client-IP", value: "127.0.0.1", desc: "Akamai-specific IP override" },
    { name: "Cluster-Client-IP", value: "127.0.0.1", desc: "Cluster-level IP override" },
    { name: "X-ProxyUser-Ip", value: "127.0.0.1", desc: "Proxy user IP override" },
    { name: "X-HTTP-Method-Override", value: "PUT", desc: "Method override to bypass method restrictions" },
    { name: "X-Method-Override", value: "PUT", desc: "Alternative method override" },
    { name: "X-HTTP-Method", value: "PUT", desc: "Method override for REST APIs" }
];

var hiddenQueryParams = [
    { name: "debug", desc: "May enable debug mode with verbose error output" },
    { name: "test", desc: "May enable testing mode with different behavior" },
    { name: "admin", desc: "May enable admin functionality" },
    { name: "internal", desc: "May expose internal endpoints" },
    { name: "verbose", desc: "May enable verbose logging output" },
    { name: "trace", desc: "May enable request tracing" },
    { name: "dev", desc: "May enable development mode" },
    { name: "staging", desc: "May switch to staging environment" },
    { name: "preview", desc: "May enable preview features" },
    { name: "beta", desc: "May enable beta features" },
    { name: "v2", desc: "May access v2 of the API" },
    { name: "format", desc: "May change response format (JSON, XML)" },
    { name: "callback", desc: "JSONP callback — potential XSS if reflected" },
    { name: "jsonp", desc: "JSONP parameter — potential XSS" },
    { name: "_method", desc: "Method override via query parameter" },
    { name: "redirect", desc: "May control redirect destination (open redirect)" },
    { name: "next", desc: "Post-action redirect (open redirect candidate)" },
    { name: "url", desc: "URL parameter — SSRF or open redirect candidate" },
    { name: "return", desc: "Return URL — open redirect candidate" },
    { name: "returnTo", desc: "Return URL — open redirect candidate" },
    { name: "continue", desc: "Continuation URL — open redirect candidate" }
];

var cacheHeaders = [
    "X-Cache", "X-Cache-Hits", "CF-Cache-Status", "X-Varnish",
    "Age", "Cache-Control", "X-CDN", "X-Served-By",
    "X-Timer", "X-Fastly-Request-ID", "X-Amz-Cf-Id"
];

// ========== PASSIVE DETECTION ==========

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url || !resp) return [];

        var url = req.url;
        var issues = [];

        // Check if hidden headers appear in the request already
        var detectedHiddenHeaders = [];
        if (req.headers) {
            for (var h = 0; h < hiddenHeaders.length; h++) {
                var val = getHeader(req.headers, hiddenHeaders[h].name);
                if (val) {
                    detectedHiddenHeaders.push(hiddenHeaders[h].name + ": " + val + " (" + hiddenHeaders[h].desc + ")");
                }
            }
        }

        if (detectedHiddenHeaders.length > 0) {
            issues.push({
                name: "Hidden Headers Detected in Request",
                detail: "Request to " + url + " contains " + detectedHiddenHeaders.length + " hidden/override headers:\n  " +
                    detectedHiddenHeaders.join("\n  ") +
                    "\nThese headers may affect server behavior in unexpected ways.",
                severity: "medium",
                confidence: "certain",
                remediation: "Review server handling of these headers. Ensure they are not trusted from external sources.",
                url: url
            });
        }

        // Detect existing hidden query params
        var qIdx = url.indexOf("?");
        if (qIdx !== -1) {
            var queryStr = url.substring(qIdx + 1);
            for (var qp = 0; qp < hiddenQueryParams.length; qp++) {
                var paramName = hiddenQueryParams[qp].name;
                if (queryStr.indexOf(paramName + "=") !== -1) {
                    issues.push({
                        name: "Hidden Parameter in Use: " + paramName,
                        detail: "Hidden/debug parameter '" + paramName + "' found in request to " + url + ". " +
                            hiddenQueryParams[qp].desc,
                        severity: "medium",
                        confidence: "firm",
                        remediation: "Ensure hidden parameters are not accessible in production. Remove or restrict access.",
                        url: url
                    });
                }
            }
        }

        // Detect cache key behavior
        if (resp.headers) {
            var cacheIndicators = [];
            for (var ci = 0; ci < cacheHeaders.length; ci++) {
                var cacheVal = getHeader(resp.headers, cacheHeaders[ci]);
                if (cacheVal) {
                    cacheIndicators.push(cacheHeaders[ci] + ": " + cacheVal);
                }
            }

            if (cacheIndicators.length > 0) {
                var xCache = getHeader(resp.headers, "X-Cache") || getHeader(resp.headers, "CF-Cache-Status") || "";
                var isHit = xCache.toLowerCase().indexOf("hit") !== -1;

                if (isHit) {
                    issues.push({
                        name: "Cache Detected (Param Mining Target)",
                        detail: "Caching detected at " + url + " with cache HIT. Cache indicators: " +
                            cacheIndicators.join(", ") + ". " +
                            "Test with unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme) to find " +
                            "cache poisoning opportunities via unkeyed inputs.",
                        severity: "info",
                        confidence: "certain",
                        remediation: "Ensure all inputs that affect response content are included in the cache key.",
                        url: url
                    });
                }
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Param Miner] Found " + issues.length + " finding(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Mine Hidden Parameters", "mine-params");
callbacks.registerContextMenuHandler("mine-params", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Mining Hidden Parameters at " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";
    var findings = [];

    // Get baseline response
    callbacks.printOutput("[Param Miner] Fetching baseline response...");
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Param Miner] ERROR: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Param Miner] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Test each hidden header one at a time
    callbacks.printOutput("[Param Miner] Testing " + hiddenHeaders.length + " hidden headers...");
    for (var h = 0; h < hiddenHeaders.length; h++) {
        var hdr = hiddenHeaders[h];
        var testHeaders = {};
        var oKeys = Object.keys(originalHeaders);
        for (var k = 0; k < oKeys.length; k++) {
            testHeaders[oKeys[k]] = originalHeaders[oKeys[k]];
        }
        testHeaders[hdr.name] = hdr.value;

        var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, body);
        if (!resp || !resp.status) continue;

        var respLen = resp.body ? resp.body.length : 0;
        var statusDiff = resp.status !== baseline.status;
        var lenDiff = Math.abs(respLen - baselineLen);
        var significantChange = statusDiff || lenDiff > Math.max(10, baselineLen * 0.02);

        // Also check if the injected value appears in the response
        var reflected = resp.body && resp.body.indexOf(hdr.value) !== -1;

        if (significantChange || reflected) {
            var detail = hdr.name + ": " + hdr.value + " => HTTP " + resp.status + " (" + respLen + " bytes)";
            if (statusDiff) detail += " [STATUS CHANGED from " + baseline.status + "]";
            if (lenDiff > 0) detail += " [SIZE DIFF: " + lenDiff + " bytes]";
            if (reflected) detail += " [VALUE REFLECTED IN RESPONSE]";
            callbacks.printOutput("[Param Miner] FOUND: " + detail);

            var severity = reflected ? "high" : (statusDiff ? "medium" : "low");
            helpers.reportFinding(
                "Hidden Header Affects Response: " + hdr.name,
                severity,
                "Adding header '" + hdr.name + ": " + hdr.value + "' to " + targetURL +
                " changed the response. " + hdr.desc +
                "\nBaseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)" +
                "\nWith header: HTTP " + resp.status + " (" + respLen + " bytes)" +
                (reflected ? "\nThe injected value was REFLECTED in the response body." : ""),
                targetURL
            );
            findings.push({ name: "Hidden header: " + hdr.name, severity: severity, url: targetURL });
        }
    }

    // Test hidden query params
    callbacks.printOutput("[Param Miner] Testing " + hiddenQueryParams.length + " hidden query parameters...");
    var separator = targetURL.indexOf("?") !== -1 ? "&" : "?";
    for (var q = 0; q < hiddenQueryParams.length; q++) {
        var param = hiddenQueryParams[q];
        var testUrl = targetURL + separator + param.name + "=1";
        var qResp = helpers.makeHttpRequest(method, testUrl, originalHeaders, body);
        if (!qResp || !qResp.status) continue;

        var qLen = qResp.body ? qResp.body.length : 0;
        var qStatusDiff = qResp.status !== baseline.status;
        var qLenDiff = Math.abs(qLen - baselineLen);
        var qSignificant = qStatusDiff || qLenDiff > Math.max(10, baselineLen * 0.02);

        if (qSignificant) {
            var qDetail = "?" + param.name + "=1 => HTTP " + qResp.status + " (" + qLen + " bytes)";
            if (qStatusDiff) qDetail += " [STATUS CHANGED from " + baseline.status + "]";
            if (qLenDiff > 0) qDetail += " [SIZE DIFF: " + qLenDiff + " bytes]";
            callbacks.printOutput("[Param Miner] FOUND: " + qDetail);

            helpers.reportFinding(
                "Hidden Query Parameter Affects Response: " + param.name,
                qStatusDiff ? "medium" : "low",
                "Adding '" + param.name + "=1' to " + targetURL + " changed the response. " + param.desc +
                "\nBaseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)" +
                "\nWith param: HTTP " + qResp.status + " (" + qLen + " bytes)",
                targetURL
            );
            findings.push({ name: "Hidden param: " + param.name, severity: qStatusDiff ? "medium" : "low", url: testUrl });
        }
    }

    callbacks.printOutput("[Param Miner] === Parameter mining complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Test Cache Poisoning", "test-cache");
callbacks.registerContextMenuHandler("test-cache", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Testing Cache Poisoning at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var findings = [];

    // Step 1: Check if the page is cached
    callbacks.printOutput("[Param Miner] Checking if response is cached...");
    var resp1 = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    if (!resp1 || !resp1.status) {
        callbacks.printOutput("[Param Miner] ERROR: Could not reach target.");
        return null;
    }

    var isCached = false;
    var cacheEvidence = [];
    for (var ci = 0; ci < cacheHeaders.length; ci++) {
        var chVal = getHeader(resp1.headers, cacheHeaders[ci]);
        if (chVal) {
            cacheEvidence.push(cacheHeaders[ci] + ": " + chVal);
            var chLower = chVal.toLowerCase();
            if (chLower.indexOf("hit") !== -1 || chLower.indexOf("miss") !== -1) {
                isCached = true;
            }
        }
    }

    if (cacheEvidence.length === 0) {
        callbacks.printOutput("[Param Miner] No caching headers detected. Cache poisoning less likely.");
    } else {
        callbacks.printOutput("[Param Miner] Cache indicators: " + cacheEvidence.join(", "));
    }

    // Step 2: Test cache poisoning via X-Forwarded-Host
    var canary = "pry-cache-" + Date.now();
    var poisonHeaders = [
        { name: "X-Forwarded-Host", value: canary + ".example.com" },
        { name: "X-Forwarded-Scheme", value: "nothttps" },
        { name: "X-Forwarded-Proto", value: "nothttps" },
        { name: "X-Host", value: canary + ".example.com" },
        { name: "X-Forwarded-Port", value: "1337" }
    ];

    // Use a cache-buster to get a fresh cache entry
    var buster = "cachebuster=" + Date.now();
    var separator = targetURL.indexOf("?") !== -1 ? "&" : "?";
    var busterURL = targetURL + separator + buster;

    for (var p = 0; p < poisonHeaders.length; p++) {
        var poison = poisonHeaders[p];
        var poisonHdrs = {};
        var hKeys = Object.keys(originalHeaders);
        for (var hk = 0; hk < hKeys.length; hk++) {
            poisonHdrs[hKeys[hk]] = originalHeaders[hKeys[hk]];
        }
        poisonHdrs[poison.name] = poison.value;

        // Send poisoned request
        callbacks.printOutput("[Param Miner] Sending poisoned request with " + poison.name + ": " + poison.value);
        var poisonResp = helpers.makeHttpRequest("GET", busterURL, poisonHdrs, "");
        if (!poisonResp || !poisonResp.status) continue;

        // Check if the poison value appears in the response
        if (poisonResp.body && poisonResp.body.indexOf(poison.value) !== -1) {
            callbacks.printOutput("[Param Miner] Poison value reflected! Checking if it persists in cache...");

            // Fetch again WITHOUT the poison header to see if it was cached
            var verifyResp = helpers.makeHttpRequest("GET", busterURL, originalHeaders, "");
            if (verifyResp && verifyResp.body && verifyResp.body.indexOf(poison.value) !== -1) {
                callbacks.printOutput("[Param Miner] CRITICAL: Cache poisoning confirmed via " + poison.name + "!");
                helpers.reportFinding(
                    "Cache Poisoning via " + poison.name,
                    "high",
                    "The server reflects the value of '" + poison.name + "' in its response, and the poisoned " +
                    "response was cached. A subsequent request WITHOUT the header returned the poisoned content. " +
                    "This allows an attacker to serve malicious content to all users.\n" +
                    "Poison header: " + poison.name + ": " + poison.value +
                    "\nTarget: " + targetURL,
                    targetURL
                );
                findings.push({ name: "Cache Poisoning via " + poison.name, severity: "high", url: targetURL });
            } else {
                callbacks.printOutput("[Param Miner] Value reflected but NOT cached (unkeyed input without cache persistence).");
                helpers.reportFinding(
                    "Unkeyed Input Reflected: " + poison.name,
                    "medium",
                    "The header '" + poison.name + "' is reflected in the response from " + targetURL +
                    " but the poisoned value was not cached. This is still a potential issue if caching " +
                    "behavior changes or for targeted attacks.",
                    targetURL
                );
                findings.push({ name: "Unkeyed input: " + poison.name, severity: "medium", url: targetURL });
            }
        }
    }

    callbacks.printOutput("[Param Miner] === Cache poisoning test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Extended Parameter Wordlist Mining ==========

var extendedParamWordlist = [
    "debug", "test", "admin", "internal", "verbose", "trace", "dev", "staging",
    "preview", "beta", "v2", "format", "callback", "jsonp", "_method", "redirect",
    "next", "url", "return", "returnTo", "continue", "goto", "destination", "redir",
    "forward", "target", "source", "ref", "path", "template", "include", "page",
    "view", "action", "do", "func", "handler", "module", "controller", "lang",
    "locale", "theme", "skin", "style", "token", "csrf", "nonce", "timestamp",
    "sign", "hash", "key", "secret", "password", "user", "username", "email",
    "role", "type", "mode", "env", "config", "settings", "profile", "output",
    "render", "display", "show", "hide", "enable", "disable", "on", "off",
    "true", "false", "yes", "no", "raw", "plain", "xml", "json", "csv",
    "download", "export", "import", "upload", "file", "filename", "dir",
    "sort", "order", "limit", "offset", "page_size", "per_page", "fields",
    "expand", "include_deleted", "all", "filter", "search", "q", "query",
    "id", "ids", "uid", "uuid", "slug"
];

callbacks.addContextMenuItem("Deep Parameter Mine (100+ params)", "deep-mine");
callbacks.registerContextMenuHandler("deep-mine", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Deep Parameter Mining (100+ candidates) ===");
    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    // Baseline with cache buster
    var buster = "_prycb=" + Date.now();
    var sep = targetURL.indexOf("?") !== -1 ? "&" : "?";
    var baselineURL = targetURL + sep + buster;
    callbacks.printOutput("[Param Miner] Fetching baseline (with cache buster)...");
    var baseline = helpers.makeHttpRequest(method, baselineURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Param Miner] ERROR: No baseline."); return null; }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    var baselineHash = baselineLen; // Simple fingerprint
    callbacks.printOutput("[Param Miner] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Test each param with cache buster
    var allParams = hiddenQueryParams.map(function(p) { return p.name; }).concat(extendedParamWordlist);
    // Deduplicate
    var seen = {};
    var uniqueParams = [];
    for (var d = 0; d < allParams.length; d++) {
        if (!seen[allParams[d]]) { seen[allParams[d]] = true; uniqueParams.push(allParams[d]); }
    }

    callbacks.printOutput("[Param Miner] Testing " + uniqueParams.length + " parameters...");
    for (var i = 0; i < uniqueParams.length; i++) {
        var param = uniqueParams[i];
        var testBuster = "_prycb=" + Date.now() + i;
        var testSep = targetURL.indexOf("?") !== -1 ? "&" : "?";
        var testURL = targetURL + testSep + param + "=pry_test_" + i + "&" + testBuster;

        var resp = helpers.makeHttpRequest(method, testURL, originalHeaders, body);
        if (!resp || !resp.status) continue;

        var respLen = resp.body ? resp.body.length : 0;
        var statusDiff = resp.status !== baseline.status;
        var lenDiff = Math.abs(respLen - baselineLen);
        var significant = statusDiff || lenDiff > Math.max(10, baselineLen * 0.02);
        var reflected = resp.body && resp.body.indexOf("pry_test_" + i) !== -1;

        if (significant || reflected) {
            var severity = reflected ? "high" : (statusDiff ? "medium" : "low");
            var detail = param + " => HTTP " + resp.status + " (" + respLen + " bytes)";
            if (statusDiff) detail += " [STATUS CHANGED]";
            if (lenDiff > 0) detail += " [SIZE DIFF: " + lenDiff + "]";
            if (reflected) detail += " [VALUE REFLECTED]";
            callbacks.printOutput("[Param Miner] FOUND: " + detail);
            helpers.reportFinding("Hidden Parameter: " + param, severity,
                "Parameter '" + param + "' affects response at " + targetURL + ". " + detail, targetURL);
            findings.push({ name: param, severity: severity });
        }
    }
    callbacks.printOutput("[Param Miner] === Deep mine complete: " + findings.length + "/" + uniqueParams.length + " params affect response ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Body Parameter Mining (JSON/Form) ==========

callbacks.addContextMenuItem("Mine Body Parameters", "mine-body-params");
callbacks.registerContextMenuHandler("mine-body-params", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Body Parameter Mining ===");
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    if (!body || body.length < 2) {
        callbacks.printOutput("[Param Miner] No request body. Switching to POST with JSON body test.");
    }

    // Determine content type
    var contentType = "";
    var hKeys = Object.keys(originalHeaders);
    for (var h = 0; h < hKeys.length; h++) {
        if (hKeys[h].toLowerCase() === "content-type") contentType = originalHeaders[hKeys[h]].toLowerCase();
    }

    var baseline = helpers.makeHttpRequest("POST", targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Param Miner] No baseline."); return null; }
    var baselineLen = baseline.body ? baseline.body.length : 0;

    var bodyParams = ["admin", "role", "debug", "test", "internal", "verbose", "is_admin",
        "user_type", "privilege", "access_level", "permissions", "group", "tier"];

    if (contentType.indexOf("json") !== -1 || (body && body.charAt(0) === "{")) {
        // JSON body mining
        callbacks.printOutput("[Param Miner] Testing " + bodyParams.length + " JSON body parameters...");
        for (var j = 0; j < bodyParams.length; j++) {
            var testBody = body;
            if (testBody.charAt(testBody.length - 1) === "}") {
                var needsComma = /["\d\]\}]$/.test(testBody.substring(0, testBody.length - 1).replace(/\s+$/, ""));
                testBody = testBody.substring(0, testBody.length - 1) + (needsComma ? "," : "") + '"' + bodyParams[j] + '":true}';
            } else {
                testBody = '{"' + bodyParams[j] + '":true}';
            }
            var resp = helpers.makeHttpRequest("POST", targetURL, originalHeaders, testBody);
            if (resp && resp.status !== baseline.status) {
                callbacks.printOutput("[Param Miner] FOUND: JSON param '" + bodyParams[j] + "' changed status " + baseline.status + " → " + resp.status);
                helpers.reportFinding("Hidden JSON Body Parameter: " + bodyParams[j], "medium",
                    "Adding '" + bodyParams[j] + "' to JSON body changed response from HTTP " + baseline.status + " to " + resp.status, targetURL);
                findings.push({ name: bodyParams[j], severity: "medium" });
            }
        }
    } else {
        // Form body mining
        callbacks.printOutput("[Param Miner] Testing " + bodyParams.length + " form body parameters...");
        for (var f = 0; f < bodyParams.length; f++) {
            var formBody = body ? body + "&" + bodyParams[f] + "=true" : bodyParams[f] + "=true";
            var formHeaders = {};
            for (var fh = 0; fh < hKeys.length; fh++) formHeaders[hKeys[fh]] = originalHeaders[hKeys[fh]];
            if (!contentType) formHeaders["Content-Type"] = "application/x-www-form-urlencoded";
            var formResp = helpers.makeHttpRequest("POST", targetURL, formHeaders, formBody);
            if (formResp && formResp.status !== baseline.status) {
                callbacks.printOutput("[Param Miner] FOUND: Form param '" + bodyParams[f] + "' changed status");
                helpers.reportFinding("Hidden Form Body Parameter: " + bodyParams[f], "medium",
                    "Adding '" + bodyParams[f] + "' to form body changed response at " + targetURL, targetURL);
                findings.push({ name: bodyParams[f], severity: "medium" });
            }
        }
    }
    callbacks.printOutput("[Param Miner] === Body mining complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Timing-Based Parameter Detection ==========

callbacks.addContextMenuItem("Timing-Based Parameter Detection", "mine-timing");
callbacks.registerContextMenuHandler("mine-timing", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Timing-Based Parameter Detection ===");
    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var findings = [];

    // Baseline timing (3 samples)
    var baselineTimes = [];
    for (var b = 0; b < 3; b++) {
        var start = Date.now();
        helpers.makeHttpRequest(method, targetURL, originalHeaders, "");
        baselineTimes.push(Date.now() - start);
    }
    var baselineAvg = 0;
    for (var bt = 0; bt < baselineTimes.length; bt++) baselineAvg += baselineTimes[bt];
    baselineAvg = baselineAvg / baselineTimes.length;
    callbacks.printOutput("[Param Miner] Baseline timing: " + Math.round(baselineAvg) + "ms avg");

    var timingParams = ["sleep", "wait", "delay", "timeout", "time", "duration", "pause"];
    var sep = targetURL.indexOf("?") !== -1 ? "&" : "?";

    for (var t = 0; t < timingParams.length; t++) {
        var testURL = targetURL + sep + timingParams[t] + "=3000";
        var tStart = Date.now();
        helpers.makeHttpRequest(method, testURL, originalHeaders, "");
        var elapsed = Date.now() - tStart;

        if (elapsed > baselineAvg + 2500) { // > 2.5s slower
            callbacks.printOutput("[Param Miner] TIMING HIT: '" + timingParams[t] + "' added " + (elapsed - Math.round(baselineAvg)) + "ms delay!");
            helpers.reportFinding("Timing-Sensitive Parameter: " + timingParams[t], "medium",
                "Parameter '" + timingParams[t] + "=3000' caused " + elapsed + "ms response (baseline: " + Math.round(baselineAvg) + "ms). " +
                "The server may process this as a delay value.", targetURL);
            findings.push({ name: timingParams[t], severity: "medium" });
        }
    }
    callbacks.printOutput("[Param Miner] === Timing detection complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[Param Miner] v3 loaded — " + hiddenHeaders.length + " headers, " + hiddenQueryParams.length + " params + 100 extended + body mining + timing detection");
