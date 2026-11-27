// Param Miner — Hidden parameter discovery + active cache poisoning testing
// Passive: Detects hidden headers, hidden query params, cache behavior.
// Active: Mines hidden headers/params (50+ wordlist), body params (JSON/form),
//         cache poisoning, timing-based detection, cache-buster rotation,
//         response fingerprinting (status, length, body hash, headers).

registerExtenderCallbacks({
    extensionName: "Param Miner",
    extensionDescription: "50+ params, body mining, timing detection, response fingerprinting, cache-buster rotation, cache poisoning",
    extensionVersion: "3.1.0",
    extensionAuthor: "Pry"
});

function getHeader(headers, name) {
    if (!headers) return null;
    var keys = Object.keys(headers);
    var lower = name.toLowerCase();
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lower) return headers[keys[i]];
    }
    return null;
}

function copyObj(src) {
    if (!src) return {};
    var out = {};
    var keys = Object.keys(src);
    for (var i = 0; i < keys.length; i++) out[keys[i]] = src[keys[i]];
    return out;
}

// Simple hash for body fingerprinting
function simpleHash(str) {
    if (!str) return "0";
    var hash = 0;
    for (var i = 0; i < str.length; i++) {
        hash = ((hash * 31) + str.charCodeAt(i)) | 0;
    }
    return String(hash >>> 0);
}

function cacheBuster() {
    return "_prycb" + Date.now() + Math.floor(Math.random() * 10000);
}

// Response fingerprint: status + length + body hash + header set
function fingerprint(resp) {
    if (!resp) return null;
    var hdrs = resp.headers || {};
    var hdrKeys = Object.keys(hdrs);
    var hdrList = [];
    for (var i = 0; i < hdrKeys.length; i++) hdrList.push(hdrKeys[i].toLowerCase());
    hdrList.sort();
    return {
        status: resp.status || 0,
        length: resp.body ? resp.body.length : 0,
        bodyHash: simpleHash(resp.body || ""),
        headerSet: hdrList.join(","),
        contentType: getHeader(hdrs, "Content-Type") || ""
    };
}

function fpChanged(fp1, fp2) {
    if (!fp1 || !fp2) return false;
    return fp1.status !== fp2.status ||
        Math.abs(fp1.length - fp2.length) > Math.max(10, fp1.length * 0.02) ||
        fp1.bodyHash !== fp2.bodyHash ||
        fp1.headerSet !== fp2.headerSet;
}

function fpSummary(fp) {
    if (!fp) return "(no response)";
    return "HTTP " + fp.status + ", " + fp.length + " bytes, hash=" + fp.bodyHash;
}

var hiddenHeaders = [
    { name: "X-Forwarded-Host", value: "param-miner-test.example.com", desc: "Host header override - cache poisoning or SSRF" },
    { name: "X-Original-URL", value: "/param-miner-probe", desc: "IIS/Nginx URL rewrite bypass" },
    { name: "X-Rewrite-URL", value: "/param-miner-probe", desc: "URL rewrite override" },
    { name: "X-Forwarded-Scheme", value: "nothttps", desc: "Protocol override - redirect loops" },
    { name: "X-Forwarded-Proto", value: "nothttps", desc: "Protocol override - mixed content" },
    { name: "X-Forwarded-Port", value: "1337", desc: "Port override - routing changes" },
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
    { name: "X-HTTP-Method", value: "PUT", desc: "Method override for REST APIs" },
    { name: "X-Forwarded-Server", value: "param-miner-test.example.com", desc: "Forwarded server override" },
    { name: "X-Forwarded-Prefix", value: "/admin", desc: "Path prefix override" },
    { name: "X-Original-Host", value: "param-miner-test.example.com", desc: "Original host override" },
    { name: "X-Backend-Host", value: "param-miner-test.example.com", desc: "Backend routing override" },
    { name: "X-Debug", value: "1", desc: "Debug mode activation" },
    { name: "X-Debug-Mode", value: "true", desc: "Debug mode activation" },
    { name: "X-Cluster-Client-IP", value: "127.0.0.1", desc: "Cluster IP override" },
    { name: "CF-Connecting-IP", value: "127.0.0.1", desc: "Cloudflare IP override" },
    { name: "Fastly-Client-IP", value: "127.0.0.1", desc: "Fastly CDN IP override" },
    { name: "X-Azure-ClientIP", value: "127.0.0.1", desc: "Azure client IP override" },
    { name: "X-Akamai-Debug", value: "true", desc: "Akamai debug mode" }
];

// 60+ hidden query params wordlist
var hiddenQueryParams = [
    { name: "debug", desc: "May enable debug mode with verbose error output" },
    { name: "test", desc: "May enable testing mode" },
    { name: "admin", desc: "May enable admin functionality" },
    { name: "internal", desc: "May expose internal endpoints" },
    { name: "verbose", desc: "May enable verbose logging output" },
    { name: "trace", desc: "May enable request tracing" },
    { name: "dev", desc: "May enable development mode" },
    { name: "staging", desc: "May switch to staging environment" },
    { name: "preview", desc: "May enable preview features" },
    { name: "beta", desc: "May enable beta features" },
    { name: "format", desc: "May change response format (JSON, XML)" },
    { name: "callback", desc: "JSONP callback - potential XSS if reflected" },
    { name: "jsonp", desc: "JSONP parameter - potential XSS" },
    { name: "_method", desc: "Method override via query parameter" },
    { name: "redirect", desc: "May control redirect destination (open redirect)" },
    { name: "next", desc: "Post-action redirect (open redirect candidate)" },
    { name: "url", desc: "URL parameter - SSRF or open redirect candidate" },
    { name: "return", desc: "Return URL - open redirect candidate" },
    { name: "returnTo", desc: "Return URL - open redirect candidate" },
    { name: "continue", desc: "Continuation URL - open redirect candidate" },
    { name: "goto", desc: "Goto URL - open redirect candidate" },
    { name: "destination", desc: "Destination URL - open redirect candidate" },
    { name: "redir", desc: "Redirect URL - open redirect candidate" },
    { name: "forward", desc: "Forward URL - SSRF or open redirect" },
    { name: "target", desc: "Target URL - SSRF candidate" },
    { name: "source", desc: "Source URL - SSRF candidate" },
    { name: "ref", desc: "Reference URL - open redirect" },
    { name: "path", desc: "Path parameter - path traversal candidate" },
    { name: "template", desc: "Template parameter - SSTI candidate" },
    { name: "include", desc: "Include parameter - LFI/RFI candidate" },
    { name: "page", desc: "Page parameter - LFI candidate" },
    { name: "view", desc: "View parameter - LFI candidate" },
    { name: "action", desc: "Action parameter - may trigger different operations" },
    { name: "do", desc: "Action parameter" },
    { name: "func", desc: "Function parameter - may invoke server functions" },
    { name: "handler", desc: "Handler parameter - may route to different handlers" },
    { name: "module", desc: "Module parameter - may load different modules" },
    { name: "controller", desc: "Controller parameter - may route to different controllers" },
    { name: "lang", desc: "Language parameter - may enable path traversal" },
    { name: "locale", desc: "Locale parameter" },
    { name: "theme", desc: "Theme parameter - may enable path traversal" },
    { name: "skin", desc: "Skin parameter" },
    { name: "style", desc: "Style parameter - may load external resources" },
    { name: "token", desc: "Token parameter - may bypass authentication" },
    { name: "csrf", desc: "CSRF token parameter" },
    { name: "nonce", desc: "Nonce parameter" },
    { name: "timestamp", desc: "Timestamp parameter - may affect caching" },
    { name: "sign", desc: "Signature parameter" },
    { name: "hash", desc: "Hash parameter" },
    { name: "key", desc: "Key parameter - may bypass access controls" },
    { name: "v2", desc: "May access v2 of the API" },
    { name: "api_key", desc: "API key parameter" },
    { name: "access_token", desc: "OAuth access token" },
    { name: "output", desc: "Output format parameter" },
    { name: "type", desc: "Type parameter - may change behavior" },
    { name: "mode", desc: "Mode parameter - may enable different modes" },
    { name: "env", desc: "Environment parameter" },
    { name: "config", desc: "Config parameter - may expose configuration" },
    { name: "file", desc: "File parameter - LFI/RFI candidate" },
    { name: "dir", desc: "Directory parameter - path traversal candidate" },
    { name: "load", desc: "Load parameter - may include files or modules" },
    { name: "read", desc: "Read parameter - file read candidate" },
    { name: "fetch", desc: "Fetch parameter - SSRF candidate" }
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

        // Hidden headers in request
        var detectedHiddenHeaders = [];
        if (req.headers) {
            for (var h = 0; h < hiddenHeaders.length; h++) {
                var val = getHeader(req.headers, hiddenHeaders[h].name);
                if (val) detectedHiddenHeaders.push(hiddenHeaders[h].name + ": " + val + " (" + hiddenHeaders[h].desc + ")");
            }
        }
        if (detectedHiddenHeaders.length > 0) {
            issues.push({
                name: "Hidden Headers Detected in Request",
                detail: "Request to " + url + " contains " + detectedHiddenHeaders.length + " hidden/override headers:\n  " + detectedHiddenHeaders.join("\n  "),
                severity: "medium", confidence: "certain", url: url
            });
        }

        // Hidden query params in use
        var qIdx = url.indexOf("?");
        if (qIdx !== -1) {
            var queryStr = url.substring(qIdx + 1).split("#")[0];
            var present = {};
            var pairs = queryStr.split("&");
            for (var pi = 0; pi < pairs.length; pi++) {
                var pname = pairs[pi].split("=")[0];
                try { pname = decodeURIComponent(pname); } catch (e) {}
                if (pname) present[pname.toLowerCase()] = true;
            }
            for (var qp = 0; qp < hiddenQueryParams.length; qp++) {
                if (present[hiddenQueryParams[qp].name.toLowerCase()]) {
                    issues.push({
                        name: "Interesting Parameter in Use: " + hiddenQueryParams[qp].name,
                        detail: "Parameter '" + hiddenQueryParams[qp].name + "' found in request to " + url + ". " + hiddenQueryParams[qp].desc,
                        severity: "info", confidence: "tentative", url: url
                    });
                }
            }
        }

        // Cache detection
        if (resp.headers) {
            var cacheIndicators = [];
            for (var ci = 0; ci < cacheHeaders.length; ci++) {
                var cacheVal = getHeader(resp.headers, cacheHeaders[ci]);
                if (cacheVal) cacheIndicators.push(cacheHeaders[ci] + ": " + cacheVal);
            }
            if (cacheIndicators.length > 0) {
                var xCache = getHeader(resp.headers, "X-Cache") || getHeader(resp.headers, "CF-Cache-Status") || "";
                if (xCache.toLowerCase().indexOf("hit") !== -1) {
                    issues.push({
                        name: "Cache Detected (Param Mining Target)",
                        detail: "Caching detected at " + url + " with cache HIT. Indicators: " + cacheIndicators.join(", "),
                        severity: "info", confidence: "certain", url: url
                    });
                }
            }
        }

        if (issues.length > 0) callbacks.printOutput("[Param Miner] Found " + issues.length + " finding(s) at " + url);
        return issues;
    }
});

// ========== ACTIVE: Mine Hidden Parameters ==========

callbacks.addContextMenuItem("Mine Hidden Parameters", "mine-params");
callbacks.registerContextMenuHandler("mine-params", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Mining Hidden Parameters at " + targetURL + " ===");

    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    // Baseline with cache buster
    var cb = cacheBuster();
    var sep = targetURL.indexOf("?") !== -1 ? "&" : "?";
    var baselineURL = targetURL + sep + cb + "=1";
    callbacks.printOutput("[Param Miner] Fetching baseline (with cache buster)...");
    var baseline = helpers.makeHttpRequest(method, baselineURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Param Miner] ERROR: Could not reach target."); return null; }
    var baselineFP = fingerprint(baseline);
    callbacks.printOutput("[Param Miner] Baseline: " + fpSummary(baselineFP));

    // Test hidden headers (with cache buster rotation)
    callbacks.printOutput("[Param Miner] Testing " + hiddenHeaders.length + " hidden headers...");
    for (var h = 0; h < hiddenHeaders.length; h++) {
        var hdr = hiddenHeaders[h];
        var testHeaders = copyObj(originalHeaders);
        testHeaders[hdr.name] = hdr.value;
        var hCB = cacheBuster();
        var hURL = targetURL + sep + hCB + "=1";

        var resp = helpers.makeHttpRequest(method, hURL, testHeaders, body);
        if (!resp || !resp.status) continue;

        var respFP = fingerprint(resp);
        var changed = fpChanged(baselineFP, respFP);
        var reflected = resp.body && resp.body.indexOf(hdr.value) !== -1;

        if (changed || reflected) {
            var detail = hdr.name + ": " + hdr.value + " => " + fpSummary(respFP);
            if (changed) detail += " [FINGERPRINT CHANGED]";
            if (reflected) detail += " [VALUE REFLECTED]";
            callbacks.printOutput("[Param Miner] FOUND: " + detail);

            var severity = reflected ? "high" : (respFP.status !== baselineFP.status ? "medium" : "low");
            helpers.reportFinding("Hidden Header Affects Response: " + hdr.name, severity,
                "Adding '" + hdr.name + ": " + hdr.value + "' to " + targetURL + " changed the response. " + hdr.desc +
                "\nBaseline: " + fpSummary(baselineFP) + "\nWith header: " + fpSummary(respFP) +
                (reflected ? "\nValue REFLECTED in response body." : ""), targetURL);
            findings.push({ name: "Hidden header: " + hdr.name, severity: severity, url: targetURL });
        }
    }

    // Test query params (with cache buster rotation)
    callbacks.printOutput("[Param Miner] Testing " + hiddenQueryParams.length + " hidden query parameters...");
    for (var q = 0; q < hiddenQueryParams.length; q++) {
        var param = hiddenQueryParams[q];
        var qCB = cacheBuster();
        var testUrl = targetURL + sep + param.name + "=1&" + qCB + "=1";
        var qResp = helpers.makeHttpRequest(method, testUrl, originalHeaders, body);
        if (!qResp || !qResp.status) continue;

        var qFP = fingerprint(qResp);
        if (fpChanged(baselineFP, qFP)) {
            callbacks.printOutput("[Param Miner] FOUND: ?" + param.name + "=1 => " + fpSummary(qFP));
            helpers.reportFinding("Hidden Query Parameter: " + param.name, qFP.status !== baselineFP.status ? "medium" : "low",
                "Adding '" + param.name + "=1' changed response. " + param.desc +
                "\nBaseline: " + fpSummary(baselineFP) + "\nWith param: " + fpSummary(qFP), targetURL);
            findings.push({ name: "Hidden param: " + param.name, severity: qFP.status !== baselineFP.status ? "medium" : "low" });
        }
    }

    callbacks.printOutput("[Param Miner] === Parameter mining complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Mine Body Parameters ==========

callbacks.addContextMenuItem("Mine Body Parameters", "mine-body-params");
callbacks.registerContextMenuHandler("mine-body-params", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Body Parameter Mining at " + targetURL + " ===");
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    var contentType = getHeader(originalHeaders, "Content-Type") || "";
    var isJSON = contentType.indexOf("json") !== -1 || (body && body.length > 0 && body.charAt(0) === "{");
    var isForm = contentType.indexOf("form") !== -1 || contentType.indexOf("urlencoded") !== -1;

    var postMethod = (requestData && requestData.method) || "POST";
    if (postMethod === "GET") postMethod = "POST";

    var baseline = helpers.makeHttpRequest(postMethod, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Param Miner] No baseline."); return null; }
    var baselineFP = fingerprint(baseline);
    callbacks.printOutput("[Param Miner] Baseline: " + fpSummary(baselineFP));

    var bodyParams = [
        "admin", "role", "debug", "test", "internal", "verbose", "is_admin", "isAdmin",
        "user_type", "privilege", "access_level", "permissions", "group", "tier",
        "active", "enabled", "status", "type", "mode", "env", "config",
        "password", "secret", "key", "token", "api_key",
        "redirect_uri", "callback_url", "webhook", "email", "username"
    ];

    if (isJSON || !isForm) {
        callbacks.printOutput("[Param Miner] Testing " + bodyParams.length + " JSON body parameters...");
        var jsonHeaders = copyObj(originalHeaders);
        if (!isJSON) jsonHeaders["Content-Type"] = "application/json";

        var existingBody = null;
        if (body) { try { existingBody = JSON.parse(body); } catch (e) {} }

        for (var j = 0; j < bodyParams.length; j++) {
            var pName = bodyParams[j];
            var testBody;
            if (existingBody && typeof existingBody === "object") {
                if (existingBody[pName] !== undefined) continue;
                var modified = copyObj(existingBody);
                modified[pName] = "1";
                testBody = JSON.stringify(modified);
            } else {
                var obj = {};
                obj[pName] = "1";
                testBody = JSON.stringify(obj);
            }

            var resp = helpers.makeHttpRequest(postMethod, targetURL, jsonHeaders, testBody);
            if (!resp || !resp.status) continue;
            var respFP = fingerprint(resp);
            if (fpChanged(baselineFP, respFP)) {
                callbacks.printOutput("[Param Miner] FOUND: JSON param '" + pName + "' => " + fpSummary(respFP));
                helpers.reportFinding("Hidden JSON Body Parameter: " + pName, respFP.status !== baselineFP.status ? "medium" : "low",
                    "Adding JSON key '" + pName + "' changed response.\nBaseline: " + fpSummary(baselineFP) + "\nWith param: " + fpSummary(respFP), targetURL);
                findings.push({ name: "JSON body param: " + pName, severity: respFP.status !== baselineFP.status ? "medium" : "low" });
            }
        }
    }

    if (isForm || (!isJSON && body)) {
        callbacks.printOutput("[Param Miner] Testing " + bodyParams.length + " form body parameters...");
        var formHeaders = copyObj(originalHeaders);
        if (!isForm) formHeaders["Content-Type"] = "application/x-www-form-urlencoded";

        for (var f = 0; f < bodyParams.length; f++) {
            var fName = bodyParams[f];
            if (body && body.indexOf(fName + "=") !== -1) continue;
            var formBody = body ? (body + "&" + fName + "=1") : (fName + "=1");
            var fResp = helpers.makeHttpRequest(postMethod, targetURL, formHeaders, formBody);
            if (!fResp || !fResp.status) continue;
            var fFP = fingerprint(fResp);
            if (fpChanged(baselineFP, fFP)) {
                callbacks.printOutput("[Param Miner] FOUND: Form param '" + fName + "' => " + fpSummary(fFP));
                helpers.reportFinding("Hidden Form Body Parameter: " + fName, fFP.status !== baselineFP.status ? "medium" : "low",
                    "Adding form field '" + fName + "' changed response.\nBaseline: " + fpSummary(baselineFP) + "\nWith param: " + fpSummary(fFP), targetURL);
                findings.push({ name: "Form body param: " + fName, severity: fFP.status !== baselineFP.status ? "medium" : "low" });
            }
        }
    }

    callbacks.printOutput("[Param Miner] === Body mining complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Timing-Based Parameter Detection ==========

callbacks.addContextMenuItem("Timing-Based Parameter Detection", "mine-timing");
callbacks.registerContextMenuHandler("mine-timing", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Timing-Based Parameter Detection at " + targetURL + " ===");
    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var findings = [];

    // Baseline timing (3 samples)
    callbacks.printOutput("[Param Miner] Establishing baseline timing (3 samples)...");
    var baselineTimes = [];
    for (var b = 0; b < 3; b++) {
        var start = Date.now();
        helpers.makeHttpRequest(method, targetURL, originalHeaders, "");
        baselineTimes.push(Date.now() - start);
    }
    var baselineAvg = 0;
    for (var bt = 0; bt < baselineTimes.length; bt++) baselineAvg += baselineTimes[bt];
    baselineAvg = baselineAvg / baselineTimes.length;

    var variance = 0;
    for (var bv = 0; bv < baselineTimes.length; bv++) {
        var diff = baselineTimes[bv] - baselineAvg;
        variance += diff * diff;
    }
    var baselineStddev = Math.sqrt(variance / baselineTimes.length);

    // Threshold: mean + 3*stddev or at least 200ms above baseline
    var threshold = Math.max(baselineAvg + (3 * baselineStddev), baselineAvg + 200);
    callbacks.printOutput("[Param Miner] Baseline avg: " + Math.round(baselineAvg) + "ms, stddev: " + Math.round(baselineStddev) + "ms, threshold: " + Math.round(threshold) + "ms");

    var timingParams = [
        "sleep", "wait", "delay", "timeout", "time", "timer", "duration", "pause",
        "debug", "trace", "verbose", "profile", "benchmark",
        "slow", "load", "process", "compute", "query",
        "search", "find", "lookup", "resolve", "fetch"
    ];

    var sep = targetURL.indexOf("?") !== -1 ? "&" : "?";
    callbacks.printOutput("[Param Miner] Testing " + timingParams.length + " timing-sensitive parameters...");

    for (var t = 0; t < timingParams.length; t++) {
        var tParam = timingParams[t];
        var tCB = cacheBuster();
        var testUrl = targetURL + sep + tParam + "=3000&" + tCB + "=1";
        var tStart = Date.now();
        helpers.makeHttpRequest(method, testUrl, originalHeaders, "");
        var tElapsed = Date.now() - tStart;

        if (tElapsed > threshold) {
            var timeDiff = tElapsed - Math.round(baselineAvg);
            callbacks.printOutput("[Param Miner] TIMING HIT: '" + tParam + "' took " + tElapsed + "ms (+" + timeDiff + "ms)");
            helpers.reportFinding("Timing Anomaly: Parameter '" + tParam + "'", "medium",
                "Adding '" + tParam + "=3000' increased response time to " + tElapsed + "ms (baseline: " + Math.round(baselineAvg) + "ms, threshold: " + Math.round(threshold) + "ms).", targetURL);
            findings.push({ name: "Timing anomaly: " + tParam, severity: "medium" });
        } else {
            callbacks.printOutput("[Param Miner] " + tParam + ": " + tElapsed + "ms (within baseline)");
        }
    }

    callbacks.printOutput("[Param Miner] === Timing detection complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Test Cache Poisoning ==========

callbacks.addContextMenuItem("Test Cache Poisoning", "test-cache");
callbacks.registerContextMenuHandler("test-cache", function(targetURL, requestData) {
    callbacks.printOutput("\n[Param Miner] === Testing Cache Poisoning at " + targetURL + " ===");
    var originalHeaders = (requestData && requestData.headers) || {};
    var findings = [];

    // Check if cached
    callbacks.printOutput("[Param Miner] Checking if response is cached...");
    var resp1 = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    if (!resp1 || !resp1.status) { callbacks.printOutput("[Param Miner] ERROR: Could not reach target."); return null; }

    var cacheEvidence = [];
    for (var ci = 0; ci < cacheHeaders.length; ci++) {
        var chVal = getHeader(resp1.headers, cacheHeaders[ci]);
        if (chVal) {
            cacheEvidence.push(cacheHeaders[ci] + ": " + chVal);
        }
    }
    if (cacheEvidence.length === 0) {
        callbacks.printOutput("[Param Miner] No caching headers detected.");
    } else {
        callbacks.printOutput("[Param Miner] Cache indicators: " + cacheEvidence.join(", "));
    }

    // Test cache poisoning via unkeyed headers
    var canary = "pry-cache-" + Date.now();
    var poisonHeaders = [
        { name: "X-Forwarded-Host", value: canary + ".example.com" },
        { name: "X-Forwarded-Scheme", value: "nothttps" },
        { name: "X-Forwarded-Proto", value: "nothttps" },
        { name: "X-Host", value: canary + ".example.com" },
        { name: "X-Forwarded-Port", value: "1337" },
        { name: "X-Original-URL", value: "/pry-cache-probe" },
        { name: "X-Forwarded-Prefix", value: "/evil" }
    ];

    var buster = cacheBuster();
    var sep = targetURL.indexOf("?") !== -1 ? "&" : "?";
    var busterURL = targetURL + sep + buster + "=1";

    for (var p = 0; p < poisonHeaders.length; p++) {
        var poison = poisonHeaders[p];
        var poisonHdrs = copyObj(originalHeaders);
        poisonHdrs[poison.name] = poison.value;

        callbacks.printOutput("[Param Miner] Sending poisoned request with " + poison.name + ": " + poison.value);
        var poisonResp = helpers.makeHttpRequest("GET", busterURL, poisonHdrs, "");
        if (!poisonResp || !poisonResp.status) continue;

        if (poisonResp.body && poisonResp.body.indexOf(poison.value) !== -1) {
            callbacks.printOutput("[Param Miner] Poison value reflected! Checking cache persistence...");
            var verifyResp = helpers.makeHttpRequest("GET", busterURL, originalHeaders, "");
            if (verifyResp && verifyResp.body && verifyResp.body.indexOf(poison.value) !== -1) {
                callbacks.printOutput("[Param Miner] CRITICAL: Cache poisoning confirmed via " + poison.name + "!");
                helpers.reportFinding("Cache Poisoning via " + poison.name, "high",
                    "The server reflects '" + poison.name + "' and the poisoned response was cached. " +
                    "A subsequent request WITHOUT the header returned poisoned content.", targetURL);
                findings.push({ name: "Cache Poisoning via " + poison.name, severity: "high" });
            } else {
                callbacks.printOutput("[Param Miner] Reflected but NOT cached.");
                helpers.reportFinding("Unkeyed Input Reflected: " + poison.name, "medium",
                    "'" + poison.name + "' is reflected in the response but not cached. Still a potential issue.", targetURL);
                findings.push({ name: "Unkeyed input: " + poison.name, severity: "medium" });
            }
        }
    }

    callbacks.printOutput("[Param Miner] === Cache poisoning test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[Param Miner] v3.1 loaded — " + hiddenHeaders.length + " headers, " + hiddenQueryParams.length + " params, body mining, timing detection, fingerprinting, cache-buster rotation");
