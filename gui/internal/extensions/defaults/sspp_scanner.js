// SSPP Scanner — Server-Side Prototype Pollution detection
// Detects prototype pollution attempts in JSON payloads and checks for reflected changes in responses.

registerExtenderCallbacks({
    extensionName: "SSPP Scanner",
    extensionDescription: "Server-Side Prototype Pollution scanner that detects __proto__ and constructor.prototype pollution patterns in requests and responses",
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

var pollutionPayloadPatterns = [
    { pattern: /"__proto__"\s*:/, name: "__proto__ injection", severity: "high" },
    { pattern: /"constructor"\s*:\s*\{\s*"prototype"/, name: "constructor.prototype injection", severity: "high" },
    { pattern: /"prototype"\s*:/, name: "prototype property injection", severity: "medium" },
    { pattern: /\["__proto__"\]/, name: "__proto__ bracket notation", severity: "high" },
    { pattern: /\.__proto__/, name: "__proto__ dot notation", severity: "high" }
];

var pollutionIndicators = [
    // Properties that might appear in responses if pollution succeeded
    { pattern: /"polluted"\s*:\s*true/i, name: "Pollution probe marker", confidence: "certain" },
    { pattern: /"isAdmin"\s*:\s*true/i, name: "Admin escalation via pollution", confidence: "firm" },
    { pattern: /"role"\s*:\s*"admin"/i, name: "Role escalation indicator", confidence: "tentative" },
    { pattern: /"__proto__"/, name: "__proto__ reflected in response", confidence: "firm" },
    { pattern: /"constructor"/, name: "constructor reflected in response", confidence: "tentative" }
];

// Track requests with pollution payloads to correlate with responses
var pollutionRequests = {};
var maxTracked = 100;
var trackedCount = 0;

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        // Check request body for prototype pollution payloads
        if (req.body && req.body.length > 5) {
            var ct = getHeader(req.headers, "Content-Type") || "";
            var isJSON = ct.indexOf("json") !== -1 || req.body.charAt(0) === "{" || req.body.charAt(0) === "[";

            if (isJSON) {
                for (var p = 0; p < pollutionPayloadPatterns.length; p++) {
                    if (pollutionPayloadPatterns[p].pattern.test(req.body)) {
                        issues.push({
                            name: "Prototype Pollution Payload Detected: " + pollutionPayloadPatterns[p].name,
                            detail: "Request to " + url + " contains a " + pollutionPayloadPatterns[p].name +
                                " payload in the JSON body. This is a server-side prototype pollution attempt. " +
                                "Method: " + (req.method || "unknown") + ". " +
                                "If the server uses recursive merge or deep extend functions without sanitization, " +
                                "this could pollute the Object prototype affecting all subsequent requests.",
                            severity: pollutionPayloadPatterns[p].severity,
                            confidence: "certain",
                            remediation: "Sanitize JSON input by rejecting keys named '__proto__', 'constructor', and 'prototype'. " +
                                "Use Object.create(null) for dictionary objects. Use Map instead of plain objects.",
                            url: url
                        });

                        // Track for response correlation
                        if (trackedCount < maxTracked) {
                            pollutionRequests[url] = { timestamp: Date.now(), payload: pollutionPayloadPatterns[p].name };
                            trackedCount++;
                        }
                    }
                }
            }
        }

        // Check response for pollution success indicators
        if (resp && resp.body && resp.body.length > 5) {
            var respBody = resp.body;

            for (var ri = 0; ri < pollutionIndicators.length; ri++) {
                if (pollutionIndicators[ri].pattern.test(respBody)) {
                    // Check if we sent a pollution payload to this URL
                    var wasProbed = pollutionRequests[url] !== undefined;

                    if (wasProbed) {
                        issues.push({
                            name: "Server-Side Prototype Pollution Confirmed",
                            detail: "After sending a " + pollutionRequests[url].payload + " payload to " + url +
                                ", the response contains " + pollutionIndicators[ri].name + ". " +
                                "This strongly indicates successful server-side prototype pollution.",
                            severity: "high",
                            confidence: pollutionIndicators[ri].confidence,
                            remediation: "Immediately fix the vulnerable merge/extend function. Sanitize all JSON input. " +
                                "Use Object.create(null) for untrusted data objects.",
                            url: url
                        });
                    }
                }
            }

            // Check for status code 500 after pollution attempt (crash indicator)
            if (resp.status === 500 && pollutionRequests[url]) {
                issues.push({
                    name: "Prototype Pollution May Have Caused Server Error",
                    detail: "Server returned 500 after prototype pollution payload (" +
                        pollutionRequests[url].payload + ") at " + url + ". " +
                        "This may indicate the pollution caused a crash or unexpected behavior.",
                    severity: "high",
                    confidence: "tentative",
                    remediation: "Investigate server-side handling of __proto__ and constructor properties in JSON input.",
                    url: url
                });
            }
        }

        // Detect JSON endpoints that are candidates for pollution testing
        if (req.method === "POST" || req.method === "PUT" || req.method === "PATCH") {
            if (req.body && req.body.length > 5) {
                var reqCt = getHeader(req.headers, "Content-Type") || "";
                if (reqCt.indexOf("json") !== -1) {
                    try {
                        var parsed = JSON.parse(req.body);
                        if (typeof parsed === "object" && parsed !== null) {
                            var hasNesting = false;
                            var objKeys = Object.keys(parsed);
                            for (var ok = 0; ok < objKeys.length; ok++) {
                                if (typeof parsed[objKeys[ok]] === "object" && parsed[objKeys[ok]] !== null) {
                                    hasNesting = true;
                                    break;
                                }
                            }

                            if (hasNesting && issues.length === 0) {
                                issues.push({
                                    name: "Prototype Pollution Candidate Endpoint",
                                    detail: "JSON endpoint " + (req.method || "POST") + " " + url +
                                        " accepts nested objects. Test with __proto__ pollution payloads:\n" +
                                        '  {"__proto__": {"polluted": true}}\n' +
                                        '  {"constructor": {"prototype": {"polluted": true}}}\n' +
                                        "Check if subsequent responses contain the polluted property.",
                                    severity: "info",
                                    confidence: "tentative",
                                    remediation: "Proactively sanitize JSON input against prototype pollution.",
                                    url: url
                                });
                            }
                        }
                    } catch (e) { /* not valid JSON */ }
                }
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[SSPP Scanner] Found " + issues.length + " prototype pollution finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Test SSRF Indicators", "scan");
callbacks.addContextMenuItem("Test Prototype Pollution", "test-pp");
callbacks.printOutput("[SSPP Scanner] Extension loaded — monitoring for server-side prototype pollution");
