// Scan Insertion Point — Custom injection point identification
// Identifies reflected parameters, JSON body params, reflected cookies, and reflected headers.

registerExtenderCallbacks({
    extensionName: "Scan Insertion Point",
    extensionDescription: "Identifies custom injection points by finding reflected parameters, JSON body values, cookies, and headers in responses",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

function extractQueryParams(url) {
    var params = [];
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return params;
    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);
    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx !== -1) {
            var key = pairs[i].substring(0, eqIdx);
            var value = pairs[i].substring(eqIdx + 1);
            try {
                value = helpers.urlDecode(value);
            } catch (e) { /* keep raw */ }
            if (value.length >= 3) {
                params.push({ name: key, value: value, location: "query" });
            }
        }
    }
    return params;
}

function extractBodyParams(body) {
    var params = [];
    if (!body || body.length < 3) return params;

    // Try URL-encoded body
    if (body.indexOf("=") !== -1 && body.indexOf("{") === -1) {
        var pairs = body.split("&");
        for (var i = 0; i < pairs.length; i++) {
            var eqIdx = pairs[i].indexOf("=");
            if (eqIdx !== -1) {
                var key = pairs[i].substring(0, eqIdx);
                var value = pairs[i].substring(eqIdx + 1);
                try {
                    value = helpers.urlDecode(value);
                } catch (e) { /* keep raw */ }
                if (value.length >= 3) {
                    params.push({ name: key, value: value, location: "body" });
                }
            }
        }
    }

    // Try JSON body
    if (body.charAt(0) === "{" || body.charAt(0) === "[") {
        try {
            var json = JSON.parse(body);
            var jsonParams = flattenJSON(json, "");
            for (var j = 0; j < jsonParams.length; j++) {
                params.push({ name: jsonParams[j].key, value: jsonParams[j].value, location: "json-body" });
            }
        } catch (e) { /* not valid JSON */ }
    }

    return params;
}

function flattenJSON(obj, prefix) {
    var results = [];
    if (typeof obj !== "object" || obj === null) return results;

    var keys = Object.keys(obj);
    for (var i = 0; i < keys.length; i++) {
        var fullKey = prefix ? prefix + "." + keys[i] : keys[i];
        var val = obj[keys[i]];
        if (typeof val === "string" && val.length >= 3) {
            results.push({ key: fullKey, value: val });
        } else if (typeof val === "number") {
            results.push({ key: fullKey, value: val.toString() });
        } else if (typeof val === "object" && val !== null && !Array.isArray(val)) {
            var nested = flattenJSON(val, fullKey);
            for (var n = 0; n < nested.length; n++) {
                results.push(nested[n]);
            }
        }
    }
    return results;
}

function extractCookies(headers) {
    var cookies = [];
    var cookieHeader = getHeader(headers, "Cookie");
    if (!cookieHeader) return cookies;

    var parts = cookieHeader.split(";");
    for (var i = 0; i < parts.length; i++) {
        var trimmed = parts[i].replace(/^\s+/, "").replace(/\s+$/, "");
        var eqIdx = trimmed.indexOf("=");
        if (eqIdx !== -1) {
            var name = trimmed.substring(0, eqIdx);
            var value = trimmed.substring(eqIdx + 1);
            if (value.length >= 3) {
                cookies.push({ name: name, value: value, location: "cookie" });
            }
        }
    }
    return cookies;
}

function extractRequestHeaders(headers) {
    var candidates = [];
    if (!headers) return candidates;

    var interestingHeaders = [
        "User-Agent", "Referer", "Origin", "Accept-Language",
        "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP",
        "X-Custom-Header", "X-Request-ID"
    ];

    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        var isInteresting = false;
        for (var ih = 0; ih < interestingHeaders.length; ih++) {
            if (keys[i].toLowerCase() === interestingHeaders[ih].toLowerCase()) {
                isInteresting = true;
                break;
            }
        }
        if (isInteresting && headers[keys[i]] && headers[keys[i]].length >= 3) {
            candidates.push({ name: keys[i], value: headers[keys[i]], location: "header" });
        }
    }
    return candidates;
}

function isReflected(value, body) {
    if (!value || !body || value.length < 3) return false;
    // Check for exact reflection
    if (body.indexOf(value) !== -1) return true;
    // Check URL-encoded reflection
    try {
        var encoded = helpers.urlEncode(value);
        if (encoded !== value && body.indexOf(encoded) !== -1) return true;
    } catch (e) { /* ignore */ }
    return false;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url || !resp || !resp.body) return [];
        if (resp.body.length < 10) return [];

        var url = req.url;
        var body = resp.body;
        var issues = [];

        // Collect all input sources
        var allInputs = [];

        var queryParams = extractQueryParams(url);
        for (var q = 0; q < queryParams.length; q++) {
            allInputs.push(queryParams[q]);
        }

        var bodyParams = extractBodyParams(req.body);
        for (var b = 0; b < bodyParams.length; b++) {
            allInputs.push(bodyParams[b]);
        }

        var cookies = extractCookies(req.headers);
        for (var c = 0; c < cookies.length; c++) {
            allInputs.push(cookies[c]);
        }

        var headers = extractRequestHeaders(req.headers);
        for (var h = 0; h < headers.length; h++) {
            allInputs.push(headers[h]);
        }

        // Check each input for reflection
        var reflectedInputs = [];
        for (var i = 0; i < allInputs.length; i++) {
            if (isReflected(allInputs[i].value, body)) {
                reflectedInputs.push(allInputs[i]);
            }
        }

        if (reflectedInputs.length > 0) {
            var byLocation = {};
            for (var r = 0; r < reflectedInputs.length; r++) {
                var loc = reflectedInputs[r].location;
                if (!byLocation[loc]) byLocation[loc] = [];
                byLocation[loc].push(reflectedInputs[r].name);
            }

            var locationKeys = Object.keys(byLocation);
            for (var lk = 0; lk < locationKeys.length; lk++) {
                var loc2 = locationKeys[lk];
                var paramNames = byLocation[loc2];

                issues.push({
                    name: "Reflected Input: " + loc2 + " (" + paramNames.length + " params)",
                    detail: "The following " + loc2 + " values are reflected in the response at " + url + ": " +
                        paramNames.join(", ") + ". These are potential injection point candidates for XSS, " +
                        "header injection, or template injection testing.",
                    severity: "info",
                    confidence: "certain",
                    remediation: "Test reflected parameters for XSS and injection vulnerabilities. Ensure proper output encoding.",
                    url: url
                });
            }
        }

        // Report JSON body parameters as injection candidates
        var jsonParams = [];
        for (var jp = 0; jp < bodyParams.length; jp++) {
            if (bodyParams[jp].location === "json-body") {
                jsonParams.push(bodyParams[jp].name);
            }
        }
        if (jsonParams.length > 0) {
            issues.push({
                name: "JSON Body Injection Points (" + jsonParams.length + " params)",
                detail: "JSON body parameters detected at " + url + ": " + jsonParams.join(", ") +
                    ". These are candidates for NoSQL injection, type confusion, and prototype pollution testing.",
                severity: "info",
                confidence: "certain",
                remediation: "Test JSON parameters for injection vulnerabilities including type juggling and NoSQL injection.",
                url: url
            });
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Scan Insertion Point] Found " + issues.length + " injection point group(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Scan at Custom Insertion Point", "scan");
callbacks.addContextMenuItem("Identify Injection Candidates", "identify");
callbacks.printOutput("[Scan Insertion Point] Extension loaded — identifying custom injection points in requests/responses");
