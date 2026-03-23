// GAP Param Discovery — Get All Parameters
// Extracts all parameters from responses: query params, form fields, JSON keys, URL paths.

registerExtenderCallbacks({
    extensionName: "GAP Param Discovery",
    extensionDescription: "Extracts all parameters from HTTP responses including form fields, JSON keys, URL params, and path segments",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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
    for (var i = 0; i < objKeys.length; i++) {
        keys.push(objKeys[i]);
        if (typeof obj[objKeys[i]] === "object") {
            collectKeys(obj[objKeys[i]], keys, depth + 1);
        }
    }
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

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var host = getHost(req.url);
        var body = resp.body;
        var contentType = getContentType(resp.headers);
        var allParams = [];

        allParams = allParams.concat(extractUrlsFromBody(body));

        if (contentType.indexOf("html") !== -1 || body.indexOf("<html") !== -1 || body.indexOf("<form") !== -1) {
            allParams = allParams.concat(extractFormFields(body));
        }

        if (contentType.indexOf("json") !== -1) {
            allParams = allParams.concat(extractJsonKeys(body));
        }

        allParams = allParams.concat(extractPathSegments(req.url));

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

callbacks.addContextMenuItem("GAP Parameter Discovery", "scan");
callbacks.addContextMenuItem("Extract Hidden Parameters", "extract");
callbacks.addContextMenuItem("Find Undocumented Endpoints", "find-endpoints");
callbacks.printOutput("[GAP Param Discovery] Extension loaded — extracting parameters from all response types");
