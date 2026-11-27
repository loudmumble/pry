// Param Classifier — HUNT-style parameter classification (passive)
// Inspects request parameters and classifies those commonly associated with vulnerabilities.

registerExtenderCallbacks({
    extensionName: "Param Classifier",
    extensionDescription: "HUNT-style classification of interesting HTTP parameters by vulnerability category",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var paramCategories = {
    ssrf: ["url", "uri", "path", "redirect", "callback", "next", "dest", "return", "site", "link", "domain", "proxy", "feed", "source", "target", "rurl", "src", "href"],
    sqli: ["id", "user", "username", "uid", "sort", "order", "column", "field", "search", "query", "filter", "where", "select", "table", "from", "row", "limit", "offset"],
    xss: ["name", "title", "comment", "message", "body", "content", "text", "value", "input", "output", "desc", "description", "label", "subject", "summary", "preview"],
    lfi: ["file", "filename", "path", "template", "include", "page", "doc", "folder", "dir", "pg", "style", "pdf", "document", "root", "download", "read", "conf"],
    cmdi: ["cmd", "exec", "command", "run", "ping", "ip", "host", "daemon", "upload", "process", "action", "execute", "program", "shell", "batch"]
};

var categoryDescriptions = {
    ssrf: "Server-Side Request Forgery",
    sqli: "SQL Injection",
    xss: "Cross-Site Scripting",
    lfi: "Local/Remote File Inclusion",
    cmdi: "Command Injection"
};

// A parameter's name only suggests what to test; nothing has been confirmed,
// so every category is reported as information.
var categorySeverity = {
    ssrf: "info",
    sqli: "info",
    xss: "info",
    lfi: "info",
    cmdi: "info"
};

function extractQueryParams(urlStr) {
    var params = {};
    var qIdx = urlStr.indexOf("?");
    if (qIdx === -1) return params;

    var queryStr = urlStr.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);

    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx > 0) {
            params[pairs[i].substring(0, eqIdx).toLowerCase()] = pairs[i].substring(eqIdx + 1);
        } else if (pairs[i].length > 0) {
            params[pairs[i].toLowerCase()] = "";
        }
    }
    return params;
}

function extractBodyParams(body, contentType) {
    var params = {};
    if (!body) return params;

    if (contentType.indexOf("application/x-www-form-urlencoded") !== -1) {
        var pairs = body.split("&");
        for (var i = 0; i < pairs.length; i++) {
            var eqIdx = pairs[i].indexOf("=");
            if (eqIdx > 0) {
                params[pairs[i].substring(0, eqIdx).toLowerCase()] = pairs[i].substring(eqIdx + 1);
            }
        }
    } else if (contentType.indexOf("application/json") !== -1) {
        try {
            var parsed = JSON.parse(body);
            if (parsed && typeof parsed === "object") {
                var keys = Object.keys(parsed);
                for (var j = 0; j < keys.length; j++) {
                    params[keys[j].toLowerCase()] = String(parsed[keys[j]]);
                }
            }
        } catch (e) {}
    }
    return params;
}

function classifyParam(paramName) {
    var matches = [];
    var categories = Object.keys(paramCategories);
    for (var c = 0; c < categories.length; c++) {
        var cat = categories[c];
        var words = paramCategories[cat];
        for (var w = 0; w < words.length; w++) {
            if (paramName === words[w] || paramName.indexOf(words[w]) !== -1) {
                matches.push(cat);
                break;
            }
        }
    }
    return matches;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var allParams = extractQueryParams(req.url || "");

        var contentType = "";
        if (req.headers) {
            var keys = Object.keys(req.headers);
            for (var i = 0; i < keys.length; i++) {
                if (keys[i].toLowerCase() === "content-type") {
                    contentType = req.headers[keys[i]].toLowerCase();
                    break;
                }
            }
        }

        var bodyParams = extractBodyParams(req.body || "", contentType);
        var bodyKeys = Object.keys(bodyParams);
        for (var j = 0; j < bodyKeys.length; j++) {
            allParams[bodyKeys[j]] = bodyParams[bodyKeys[j]];
        }

        var issues = [];
        var paramNames = Object.keys(allParams);
        for (var k = 0; k < paramNames.length; k++) {
            var categories = classifyParam(paramNames[k]);
            for (var c = 0; c < categories.length; c++) {
                var cat = categories[c];
                var issue = {
                    name: "Interesting Parameter [" + categoryDescriptions[cat] + "]: " + paramNames[k],
                    detail: "Parameter '" + paramNames[k] + "' (value: " + allParams[paramNames[k]].substring(0, 100) + ") is commonly associated with " + categoryDescriptions[cat] + " vulnerabilities.",
                    severity: categorySeverity[cat],
                    confidence: "tentative",
                    remediation: "Test this parameter for " + categoryDescriptions[cat] + " using targeted payloads.",
                    url: req.url
                };
                issues.push(issue);
                callbacks.printOutput("[Param Classifier] " + cat.toUpperCase() + " indicator: '" + paramNames[k] + "' at " + req.url);
            }
        }
        return issues;
    }
});

// No context menu items — Param Classifier is purely passive.
// It automatically flags interesting parameters through the scanner check.

callbacks.printOutput("[Param Classifier] Extension loaded — classifying parameters across 5 vulnerability categories");
