// Reshaper — Rule-based request/response pattern detection (passive)
// Detects common patterns: JSON error messages, CORS headers, auth tokens in URLs, debug headers.

registerExtenderCallbacks({
    extensionName: "Reshaper",
    extensionDescription: "Detects common request/response patterns and suggests modifications for security testing",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var seenFindings = {};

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
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var url = req.url;
        var host = getHost(url);

        // Detect auth tokens in URL query parameters
        var tokenPatterns = ["token", "access_token", "api_key", "apikey", "auth", "secret", "password", "session_id", "sessionid", "jwt"];
        var urlLower = url.toLowerCase();
        var qIdx = urlLower.indexOf("?");
        if (qIdx !== -1) {
            var queryStr = urlLower.substring(qIdx + 1);
            for (var t = 0; t < tokenPatterns.length; t++) {
                if (queryStr.indexOf(tokenPatterns[t] + "=") !== -1) {
                    var findKey = host + ":token_in_url:" + tokenPatterns[t];
                    if (!seenFindings[findKey]) {
                        seenFindings[findKey] = true;
                        callbacks.printOutput("[Reshaper] WARNING: Auth token '" + tokenPatterns[t] + "' found in URL query string at " + url + " — should be in headers instead");
                    }
                }
            }
        }

        // Detect sensitive data in GET request bodies (unusual pattern)
        if (req.method === "GET" && req.body && req.body.length > 0) {
            var findKey2 = host + ":get_with_body";
            if (!seenFindings[findKey2]) {
                seenFindings[findKey2] = true;
                callbacks.printOutput("[Reshaper] Unusual: GET request with body detected at " + url + " — consider if POST/PUT is more appropriate");
            }
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (!resp) return;

        var url = req.url;
        var host = getHost(url);
        var body = resp.body || "";

        // Detect JSON error responses with verbose messages
        var contentType = getHeader(resp.headers, "Content-Type") || "";
        if (contentType.toLowerCase().indexOf("json") !== -1 && body.length > 5) {
            try {
                var parsed = JSON.parse(body);
                if (parsed && typeof parsed === "object") {
                    var errorKeys = ["error", "message", "exception", "stacktrace", "stack_trace", "debug", "trace"];
                    var pKeys = Object.keys(parsed);
                    for (var e = 0; e < errorKeys.length; e++) {
                        for (var pk = 0; pk < pKeys.length; pk++) {
                            if (pKeys[pk].toLowerCase() === errorKeys[e]) {
                                var val = String(parsed[pKeys[pk]]);
                                if (val.length > 50) {
                                    var findKey3 = host + ":json_error:" + errorKeys[e];
                                    if (!seenFindings[findKey3]) {
                                        seenFindings[findKey3] = true;
                                        callbacks.printOutput("[Reshaper] Verbose JSON error at " + url + " — key '" + pKeys[pk] + "' (" + val.length + " chars). Test with malformed input.");
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            } catch (ex) {
                // Not valid JSON, skip
            }
        }

        // Detect CORS headers
        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        if (acao) {
            var findKeyCors = host + ":cors";
            if (!seenFindings[findKeyCors]) {
                seenFindings[findKeyCors] = true;
                if (acao === "*") {
                    callbacks.printOutput("[Reshaper] CORS: Wildcard (*) at " + url + " — test for credential inclusion");
                } else if (acao !== "null") {
                    var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");
                    if (acac && acac.toLowerCase() === "true") {
                        callbacks.printOutput("[Reshaper] CORS: Origin '" + acao + "' with Credentials=true at " + url + " — test origin reflection");
                    }
                }
            }
        }

        // Detect server version disclosure
        var server = getHeader(resp.headers, "Server");
        if (server) {
            var findKeyServer = host + ":server_version";
            if (!seenFindings[findKeyServer]) {
                if (/[0-9]+\.[0-9]+/.test(server)) {
                    seenFindings[findKeyServer] = true;
                    callbacks.printOutput("[Reshaper] Server version: '" + server + "' at " + url + " — check for known CVEs");
                }
            }
        }

        // Detect debug/development indicators
        var debugIndicators = ["x-debug-token", "x-debug-token-link", "x-debug-info", "x-aspnet-version", "x-aspnetmvc-version", "x-sourcefiles"];
        for (var d = 0; d < debugIndicators.length; d++) {
            var debugVal = getHeader(resp.headers, debugIndicators[d]);
            if (debugVal) {
                var findKeyDebug = host + ":debug:" + debugIndicators[d];
                if (!seenFindings[findKeyDebug]) {
                    seenFindings[findKeyDebug] = true;
                    callbacks.printOutput("[Reshaper] Debug header: " + debugIndicators[d] + "=" + debugVal + " at " + url + " — may be in debug mode");
                }
            }
        }

        // Evict old findings cache
        var fKeys = Object.keys(seenFindings);
        if (fKeys.length > 1000) {
            var removeCount = fKeys.length - 800;
            for (var r = 0; r < removeCount; r++) {
                delete seenFindings[fKeys[r]];
            }
        }
    }
});

// No context menu items — Reshaper is purely passive pattern detection.
// The patterns it flags (CORS, debug headers, tokens in URLs) are informational
// and best addressed by reviewing the passive output.

callbacks.printOutput("[Reshaper] Extension loaded — detecting patterns and suggesting request/response modifications");
