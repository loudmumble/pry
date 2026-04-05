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
    var baseURL = targetURL;
    var qIdx = baseURL.indexOf("?");
    if (qIdx !== -1) baseURL = baseURL.substring(0, qIdx);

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

callbacks.printOutput("[GAP Param Discovery] Extension loaded — passive extraction + 2 active context menu actions");
