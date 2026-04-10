// GAP Param Discovery — Active + Passive parameter extraction and reflection testing
// Passive: Extracts parameters from responses flowing through the proxy.
// Active: Fetches a URL, extracts all params, and tests for reflection.

registerExtenderCallbacks({
    extensionName: "GAP Param Discovery",
    extensionDescription: "Extracts all parameters from HTTP responses and tests for parameter reflection",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var hostParams = {};

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "unknown";
}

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

function getBaseUrl(url) {
    var qIdx = url.indexOf("?");
    if (qIdx !== -1) return url.substring(0, qIdx);
    return url;
}

function extractQueryParamsFromUrl(url) {
    var params = [];
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return params;
    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);
    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx > 0) {
            params.push(pairs[i].substring(0, eqIdx));
        } else if (pairs[i].length > 0) {
            params.push(pairs[i]);
        }
    }
    return params;
}

function extractUrlsFromBody(body) {
    var params = [];
    var urlPattern = /[?&]([a-zA-Z_][a-zA-Z0-9_]{0,50})=/g;
    var match;
    while ((match = urlPattern.exec(body)) !== null) {
        params.push(match[1]);
    }
    return params;
}

function extractFormFields(body) {
    var params = [];
    var inputPattern = /<input[^>]+name\s*=\s*["']([^"']+)["']/gi;
    var selectPattern = /<select[^>]+name\s*=\s*["']([^"']+)["']/gi;
    var textareaPattern = /<textarea[^>]+name\s*=\s*["']([^"']+)["']/gi;
    var buttonPattern = /<button[^>]+name\s*=\s*["']([^"']+)["']/gi;
    var match;

    while ((match = inputPattern.exec(body)) !== null) {
        params.push(match[1]);
    }
    while ((match = selectPattern.exec(body)) !== null) {
        params.push(match[1]);
    }
    while ((match = textareaPattern.exec(body)) !== null) {
        params.push(match[1]);
    }
    while ((match = buttonPattern.exec(body)) !== null) {
        params.push(match[1]);
    }
    return params;
}

function extractJsonKeys(body) {
    var params = [];
    try {
        var parsed = JSON.parse(body);
        if (parsed && typeof parsed === "object") {
            collectKeys(parsed, params, 0);
        }
    } catch (e) {
        var keyPattern = /"([a-zA-Z_][a-zA-Z0-9_]{0,50})"\s*:/g;
        var match;
        while ((match = keyPattern.exec(body)) !== null) {
            params.push(match[1]);
        }
    }
    return params;
}

function collectKeys(obj, keys, depth) {
    if (depth > 5) return;
    if (obj === null || typeof obj !== "object") return;

    if (Array.isArray(obj)) {
        for (var i = 0; i < obj.length && i < 20; i++) {
            if (typeof obj[i] === "object") {
                collectKeys(obj[i], keys, depth + 1);
            }
        }
        return;
    }

    var objKeys = Object.keys(obj);
    for (var j = 0; j < objKeys.length; j++) {
        keys.push(objKeys[j]);
        if (typeof obj[objKeys[j]] === "object") {
            collectKeys(obj[objKeys[j]], keys, depth + 1);
        }
    }
}

function extractJSVarParams(body) {
    var params = [];
    // Match JS variable names that look like parameter names
    var patterns = [
        /(?:var|let|const)\s+([a-zA-Z_]\w{1,30})\s*=/g,
        /params\[["']([a-zA-Z_]\w{0,30})["']\]/g,
        /\.(?:get|set|has|delete)\s*\(\s*["']([a-zA-Z_]\w{0,30})["']\s*\)/g,
        /URLSearchParams.*?\.(?:get|set|append)\s*\(\s*["']([a-zA-Z_]\w{0,30})["']/g,
        /data\s*\[\s*["']([a-zA-Z_]\w{0,30})["']\s*\]/g
    ];
    for (var p = 0; p < patterns.length; p++) {
        var match;
        patterns[p].lastIndex = 0;
        while ((match = patterns[p].exec(body)) !== null) {
            var name = match[1];
            // Filter out common JS keywords
            if (name !== "var" && name !== "let" && name !== "const" && name !== "function" &&
                name !== "return" && name !== "this" && name !== "null" && name !== "undefined" &&
                name !== "true" && name !== "false" && name !== "if" && name !== "else" &&
                name.length > 1 && name.length < 30) {
                params.push(name);
            }
        }
    }
    return params;
}

function extractPathSegments(url) {
    var params = [];
    var pathMatch = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    if (!pathMatch) return params;
    var path = pathMatch[1];
    var segments = path.split("/");
    for (var i = 0; i < segments.length; i++) {
        var seg = segments[i];
        if (seg.length > 0 && seg.length < 50 && !/^\d+$/.test(seg)) {
            params.push("path:" + seg);
        }
    }
    return params;
}

function uniqueArray(arr) {
    var seen = {};
    var result = [];
    for (var i = 0; i < arr.length; i++) {
        var lower = arr[i].toLowerCase();
        if (!seen[lower]) {
            seen[lower] = true;
            result.push(arr[i]);
        }
    }
    return result;
}

function extractAllParams(body, url, contentType) {
    var allParams = [];

    allParams = allParams.concat(extractQueryParamsFromUrl(url));
    allParams = allParams.concat(extractUrlsFromBody(body));

    if (contentType.indexOf("html") !== -1 || body.indexOf("<html") !== -1 || body.indexOf("<form") !== -1) {
        allParams = allParams.concat(extractFormFields(body));
    }

    if (contentType.indexOf("json") !== -1) {
        allParams = allParams.concat(extractJsonKeys(body));
    }

    if (contentType.indexOf("javascript") !== -1 || body.indexOf("<script") !== -1) {
        allParams = allParams.concat(extractJSVarParams(body));
    }

    allParams = allParams.concat(extractPathSegments(url));

    return uniqueArray(allParams);
}

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var host = getHost(req.url);
        var body = resp.body;
        var contentType = getContentType(resp.headers);
        var allParams = extractAllParams(body, req.url, contentType);

        if (allParams.length === 0) return [];

        if (!hostParams[host]) {
            hostParams[host] = {};
        }

        var newParams = [];
        for (var i = 0; i < allParams.length; i++) {
            var p = allParams[i];
            if (!hostParams[host][p]) {
                hostParams[host][p] = true;
                newParams.push(p);
            }
        }

        if (newParams.length === 0) return [];

        var totalCount = Object.keys(hostParams[host]).length;
        var paramList = newParams.join(", ");

        callbacks.printOutput("[GAP] Discovered " + newParams.length + " new params at " + req.url + " (total for " + host + ": " + totalCount + ")");

        return [{
            name: "Parameter Discovery: " + newParams.length + " params found",
            detail: "Discovered " + newParams.length + " new parameter(s) at " + req.url + ": " + paramList + ". Total unique parameters for " + host + ": " + totalCount + ".",
            severity: "info",
            confidence: "certain",
            remediation: "Review discovered parameters for potential injection points and hidden functionality.",
            url: req.url
        }];
    }
});

// --- Active context menu handlers ---

callbacks.addContextMenuItem("Discover Hidden GET/POST Params", "discover-params");
callbacks.registerContextMenuHandler("discover-params", function(targetURL, requestData) {
    callbacks.printOutput("[GAP] Fetching " + targetURL + " to discover hidden parameters...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[GAP] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[GAP] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var contentType = getContentType(resp.headers);
    var allParams = extractAllParams(resp.body, targetURL, contentType);

    // Filter out path: prefixed params for separate reporting
    var getPostParams = [];
    var pathParams = [];
    for (var i = 0; i < allParams.length; i++) {
        if (allParams[i].indexOf("path:") === 0) {
            pathParams.push(allParams[i].substring(5));
        } else {
            getPostParams.push(allParams[i]);
        }
    }

    if (getPostParams.length === 0 && pathParams.length === 0) {
        callbacks.printOutput("[GAP] No parameters discovered at " + targetURL);
        return;
    }

    callbacks.printOutput("[GAP] === Parameter Discovery Results for " + targetURL + " ===");

    if (getPostParams.length > 0) {
        callbacks.printOutput("[GAP] GET/POST Parameters (" + getPostParams.length + "):");
        for (var g = 0; g < getPostParams.length; g++) {
            callbacks.printOutput("[GAP]   " + getPostParams[g]);
        }
    }

    if (pathParams.length > 0) {
        callbacks.printOutput("[GAP] Path Segments (" + pathParams.length + "):");
        for (var p = 0; p < pathParams.length; p++) {
            callbacks.printOutput("[GAP]   " + pathParams[p]);
        }
    }

    callbacks.printOutput("[GAP] === Total: " + allParams.length + " unique parameters ===");
});

callbacks.addContextMenuItem("Test Parameter Reflection", "test-reflection");
callbacks.registerContextMenuHandler("test-reflection", function(targetURL, requestData) {
    callbacks.printOutput("[GAP] Fetching " + targetURL + " to discover parameters for reflection testing...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[GAP] No response from " + targetURL);
        return;
    }

    var contentType = getContentType(resp.headers);
    var allParams = extractAllParams(resp.body, targetURL, contentType);

    // Filter to only testable params (not path segments)
    var testable = [];
    for (var i = 0; i < allParams.length; i++) {
        if (allParams[i].indexOf("path:") !== 0) {
            testable.push(allParams[i]);
        }
    }

    if (testable.length === 0) {
        callbacks.printOutput("[GAP] No testable parameters found at " + targetURL);
        return;
    }

    callbacks.printOutput("[GAP] Testing " + testable.length + " parameter(s) for reflection...");

    // Strip query string from URL for base
    var baseURL = getBaseUrl(targetURL);

    var reflected = [];
    var canary = "prycanary" + Date.now().toString(36);

    // Test each param as GET param with canary value
    var limit = Math.min(testable.length, 30); // Limit to 30 to avoid overwhelming the target
    for (var t = 0; t < limit; t++) {
        var param = testable[t];
        var testURL = baseURL + "?" + helpers.urlEncode(param) + "=" + canary;
        var testResp = helpers.makeHttpRequest("GET", testURL, null, null);
        if (testResp && testResp.body && testResp.body.indexOf(canary) !== -1) {
            reflected.push(param);
            callbacks.printOutput("[GAP] REFLECTED: " + param + " reflects canary in response");
            helpers.createIssue(
                "Parameter Reflection: " + param,
                "medium",
                "Parameter '" + param + "' reflects input in the response body at " + baseURL + ". Canary value '" + canary + "' was found in response. This may indicate potential XSS or injection vulnerability.",
                baseURL
            );
        }
    }

    if (reflected.length === 0) {
        callbacks.printOutput("[GAP] No reflected parameters found (tested " + limit + " of " + testable.length + ")");
    } else {
        callbacks.printOutput("[GAP] === " + reflected.length + " reflected parameter(s) found: " + reflected.join(", ") + " ===");
    }
});

// ========== NEW: Wordlist Parameter Fuzz ==========

callbacks.addContextMenuItem("Wordlist Parameter Fuzz", "wordlist-param-fuzz");
callbacks.registerContextMenuHandler("wordlist-param-fuzz", function(targetURL, requestData) {
    callbacks.printOutput("\n[GAP] === Wordlist Parameter Fuzz at " + targetURL + " ===");

    var commonParams = [
        "id", "page", "q", "search", "query", "s", "keyword", "lang", "language",
        "url", "redirect", "next", "return", "callback", "redir", "goto", "target",
        "file", "path", "dir", "folder", "document", "template", "include",
        "user", "username", "email", "name", "login", "account", "uid", "userid",
        "token", "key", "api_key", "apikey", "secret", "auth", "session",
        "action", "cmd", "command", "exec", "type", "mode", "format", "output",
        "debug", "test", "admin", "role", "access", "level", "permission",
        "sort", "order", "limit", "offset", "count", "size", "start", "from", "to",
        "filter", "status", "category", "tag", "view", "tab"
    ];

    var baseURL = getBaseUrl(targetURL);
    var canary = "pryfuzz" + Date.now().toString(36);
    var reflected = [];
    var accepted = [];

    // Get baseline response to compare
    callbacks.printOutput("[GAP] Fetching baseline...");
    var baseline = helpers.makeHttpRequest("GET", baseURL, null, null);
    var baselineLen = (baseline && baseline.body) ? baseline.body.length : 0;

    callbacks.printOutput("[GAP] Testing " + commonParams.length + " common parameters...");

    for (var i = 0; i < commonParams.length; i++) {
        var param = commonParams[i];
        var testURL = baseURL + "?" + param + "=" + canary;
        var resp = helpers.makeHttpRequest("GET", testURL, null, null);

        if (!resp || !resp.body) continue;

        // Check for reflection
        if (resp.body.indexOf(canary) !== -1) {
            reflected.push(param);
            callbacks.printOutput("[GAP] REFLECTED: " + param + " reflects canary value");
        }

        // Check for significant response size change (param is processed)
        var sizeDiff = Math.abs(resp.body.length - baselineLen);
        if (sizeDiff > 100 && resp.status >= 200 && resp.status < 500) {
            if (reflected.indexOf(param) === -1) {
                accepted.push(param);
                callbacks.printOutput("[GAP] ACCEPTED: " + param + " changes response (delta: " + sizeDiff + " bytes)");
            }
        }
    }

    // Report reflected params
    if (reflected.length > 0) {
        callbacks.printOutput("[GAP] --- Reflected parameters (" + reflected.length + "): " + reflected.join(", "));
        helpers.reportFinding(
            "Parameter Fuzz: " + reflected.length + " Reflected Parameter(s)",
            "medium",
            "Wordlist fuzzing at " + baseURL + " found " + reflected.length + " parameter(s) that reflect input in the response: " + reflected.join(", ") + ". These may be vulnerable to XSS or injection.",
            targetURL
        );
    }

    // Report accepted (processed) params
    if (accepted.length > 0) {
        callbacks.printOutput("[GAP] --- Accepted parameters (" + accepted.length + "): " + accepted.join(", "));
        helpers.reportFinding(
            "Parameter Fuzz: " + accepted.length + " Accepted Parameter(s)",
            "info",
            "Wordlist fuzzing at " + baseURL + " found " + accepted.length + " parameter(s) that produce a different response: " + accepted.join(", ") + ". These are processed by the application and may expose hidden functionality.",
            targetURL
        );
    }

    if (reflected.length === 0 && accepted.length === 0) {
        callbacks.printOutput("[GAP] No hidden parameters discovered via wordlist fuzzing.");
    }

    callbacks.printOutput("[GAP] === Wordlist parameter fuzz complete ===\n");
});

// ========== NEW: Body Parameter Discovery ==========

callbacks.addContextMenuItem("Body Parameter Discovery", "body-param-discovery");
callbacks.registerContextMenuHandler("body-param-discovery", function(targetURL, requestData) {
    callbacks.printOutput("\n[GAP] === Body Parameter Discovery at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var canary = "prybody" + Date.now().toString(36);

    var commonBodyParams = [
        "id", "name", "email", "username", "password", "token", "action",
        "type", "status", "role", "admin", "debug", "test", "cmd",
        "query", "search", "filter", "sort", "limit", "offset",
        "url", "redirect", "callback", "file", "path", "template",
        "data", "value", "key", "secret", "method", "format", "output",
        "user_id", "account_id", "session_id", "access_token", "refresh_token",
        "csrf", "nonce", "signature", "timestamp", "version", "lang"
    ];

    // Get baseline for POST JSON
    callbacks.printOutput("[GAP] Testing JSON body parameters...");
    var jsonHeaders = {};
    var jKeys = Object.keys(originalHeaders);
    for (var jk = 0; jk < jKeys.length; jk++) {
        jsonHeaders[jKeys[jk]] = originalHeaders[jKeys[jk]];
    }
    jsonHeaders["Content-Type"] = "application/json";

    var jsonBaseline = helpers.makeHttpRequest("POST", targetURL, jsonHeaders, "{}");
    var jsonBaselineLen = (jsonBaseline && jsonBaseline.body) ? jsonBaseline.body.length : 0;
    var jsonBaselineStatus = jsonBaseline ? jsonBaseline.status : 0;

    var jsonReflected = [];
    var jsonAccepted = [];

    for (var ji = 0; ji < commonBodyParams.length; ji++) {
        var jsonBody = '{"' + commonBodyParams[ji] + '":"' + canary + '"}';
        var jsonResp = helpers.makeHttpRequest("POST", targetURL, jsonHeaders, jsonBody);
        if (!jsonResp || !jsonResp.body) continue;

        if (jsonResp.body.indexOf(canary) !== -1) {
            jsonReflected.push(commonBodyParams[ji]);
        }

        var sizeDiff = Math.abs(jsonResp.body.length - jsonBaselineLen);
        if (sizeDiff > 50 && jsonResp.status !== jsonBaselineStatus && jsonResp.status < 500) {
            if (jsonReflected.indexOf(commonBodyParams[ji]) === -1) {
                jsonAccepted.push(commonBodyParams[ji]);
            }
        }
    }

    if (jsonReflected.length > 0) {
        callbacks.printOutput("[GAP] JSON Reflected (" + jsonReflected.length + "): " + jsonReflected.join(", "));
        helpers.reportFinding(
            "Body Param Discovery: " + jsonReflected.length + " Reflected JSON Parameter(s)",
            "medium",
            "JSON body parameter fuzzing at " + targetURL + " found " + jsonReflected.length + " reflected parameter(s): " + jsonReflected.join(", "),
            targetURL
        );
    }
    if (jsonAccepted.length > 0) {
        callbacks.printOutput("[GAP] JSON Accepted (" + jsonAccepted.length + "): " + jsonAccepted.join(", "));
    }

    // Test form-encoded body parameters
    callbacks.printOutput("[GAP] Testing form-encoded body parameters...");
    var formHeaders = {};
    var fKeys = Object.keys(originalHeaders);
    for (var fk = 0; fk < fKeys.length; fk++) {
        formHeaders[fKeys[fk]] = originalHeaders[fKeys[fk]];
    }
    formHeaders["Content-Type"] = "application/x-www-form-urlencoded";

    var formBaseline = helpers.makeHttpRequest("POST", targetURL, formHeaders, "");
    var formBaselineLen = (formBaseline && formBaseline.body) ? formBaseline.body.length : 0;

    var formReflected = [];
    var formAccepted = [];

    for (var fi = 0; fi < commonBodyParams.length; fi++) {
        var formBody = commonBodyParams[fi] + "=" + canary;
        var formResp = helpers.makeHttpRequest("POST", targetURL, formHeaders, formBody);
        if (!formResp || !formResp.body) continue;

        if (formResp.body.indexOf(canary) !== -1) {
            formReflected.push(commonBodyParams[fi]);
        }

        var fSizeDiff = Math.abs(formResp.body.length - formBaselineLen);
        if (fSizeDiff > 50 && formResp.status >= 200 && formResp.status < 500) {
            if (formReflected.indexOf(commonBodyParams[fi]) === -1) {
                formAccepted.push(commonBodyParams[fi]);
            }
        }
    }

    if (formReflected.length > 0) {
        callbacks.printOutput("[GAP] Form Reflected (" + formReflected.length + "): " + formReflected.join(", "));
        helpers.reportFinding(
            "Body Param Discovery: " + formReflected.length + " Reflected Form Parameter(s)",
            "medium",
            "Form body parameter fuzzing at " + targetURL + " found " + formReflected.length + " reflected parameter(s): " + formReflected.join(", "),
            targetURL
        );
    }
    if (formAccepted.length > 0) {
        callbacks.printOutput("[GAP] Form Accepted (" + formAccepted.length + "): " + formAccepted.join(", "));
    }

    var totalFound = jsonReflected.length + jsonAccepted.length + formReflected.length + formAccepted.length;
    if (totalFound === 0) {
        callbacks.printOutput("[GAP] No hidden body parameters discovered.");
    } else {
        callbacks.printOutput("[GAP] Total body parameters discovered: " + totalFound);
    }

    callbacks.printOutput("[GAP] === Body parameter discovery complete ===\n");
});

// ========== NEW: Header Parameter Discovery ==========

callbacks.addContextMenuItem("Header Parameter Discovery", "header-param-discovery");
callbacks.registerContextMenuHandler("header-param-discovery", function(targetURL, requestData) {
    callbacks.printOutput("\n[GAP] === Header Parameter Discovery at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var canary = "pryheader" + Date.now().toString(36);

    var testHeaderNames = [
        "X-Custom-Param", "X-Forwarded-For", "X-Real-IP", "X-Originating-IP",
        "X-Client-IP", "X-Remote-Addr", "X-Host", "X-Forwarded-Host",
        "X-Original-URL", "X-Rewrite-URL", "X-Custom-IP-Authorization",
        "X-Debug", "X-Debug-Mode", "X-Test", "X-Admin", "X-Role",
        "X-User", "X-User-ID", "X-Account", "X-Token",
        "X-Api-Key", "X-Api-Version", "X-Version", "X-Request-ID",
        "X-Correlation-ID", "X-Trace-ID", "X-Session-ID",
        "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP",
        "X-Azure-ClientIP", "X-Cluster-Client-IP",
        "X-Forwarded-Proto", "X-Forwarded-Scheme", "X-Forwarded-Port",
        "X-Original-Host", "X-HTTP-Method-Override", "X-Method-Override"
    ];

    // Get baseline
    var baseline = helpers.makeHttpRequest("GET", targetURL, originalHeaders, null);
    var baselineLen = (baseline && baseline.body) ? baseline.body.length : 0;
    var baselineStatus = baseline ? baseline.status : 0;

    callbacks.printOutput("[GAP] Baseline: HTTP " + baselineStatus + " (" + baselineLen + " bytes)");
    callbacks.printOutput("[GAP] Testing " + testHeaderNames.length + " custom headers...");

    var reflected = [];
    var accepted = [];

    for (var i = 0; i < testHeaderNames.length; i++) {
        var testHeaders = {};
        var oKeys = Object.keys(originalHeaders);
        for (var ok = 0; ok < oKeys.length; ok++) {
            testHeaders[oKeys[ok]] = originalHeaders[oKeys[ok]];
        }
        testHeaders[testHeaderNames[i]] = canary;

        var resp = helpers.makeHttpRequest("GET", targetURL, testHeaders, null);
        if (!resp || !resp.body) continue;

        // Check for reflection
        if (resp.body.indexOf(canary) !== -1) {
            reflected.push(testHeaderNames[i]);
            callbacks.printOutput("[GAP] REFLECTED: " + testHeaderNames[i] + " reflects canary in response");
        }

        // Check for status code change or significant size change
        var sizeDiff = Math.abs(resp.body.length - baselineLen);
        if ((resp.status !== baselineStatus || sizeDiff > 200) && resp.status < 500) {
            if (reflected.indexOf(testHeaderNames[i]) === -1) {
                accepted.push(testHeaderNames[i] + " (HTTP " + resp.status + ", delta " + sizeDiff + "b)");
                callbacks.printOutput("[GAP] ACCEPTED: " + testHeaderNames[i] + " changes response (HTTP " + resp.status + ", delta " + sizeDiff + " bytes)");
            }
        }
    }

    if (reflected.length > 0) {
        helpers.reportFinding(
            "Header Injection: " + reflected.length + " Reflected Header(s)",
            "high",
            "Header parameter fuzzing at " + targetURL + " found " + reflected.length + " header(s) whose values are reflected in the response: " + reflected.join(", ") + ". This may enable header injection, XSS, or server-side processing bypass.",
            targetURL
        );
    }

    if (accepted.length > 0) {
        helpers.reportFinding(
            "Header Discovery: " + accepted.length + " Processed Header(s)",
            "medium",
            "Header parameter fuzzing at " + targetURL + " found " + accepted.length + " header(s) that change the response: " + accepted.join(", ") + ". These headers are processed by the application.",
            targetURL
        );
    }

    if (reflected.length === 0 && accepted.length === 0) {
        callbacks.printOutput("[GAP] No hidden header parameters discovered.");
    }

    callbacks.printOutput("[GAP] === Header parameter discovery complete ===\n");
});

callbacks.printOutput("[GAP Param Discovery] Extension loaded — passive extraction + 5 active context menu actions");
