// SSPP Scanner — Server-Side Prototype Pollution detection + active testing
// Passive: Detects __proto__ and constructor.prototype patterns in requests/responses.
// Active: Sends prototype pollution payloads and checks for reflected changes.

registerExtenderCallbacks({
    extensionName: "SSPP Scanner",
    extensionDescription: "Server-Side Prototype Pollution scanner with active testing via JSON payloads and response analysis",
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
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

var pollutionPayloadPatterns = [
    { pattern: /"__proto__"\s*:/, name: "__proto__ injection", severity: "high" },
    { pattern: /"constructor"\s*:\s*\{\s*"prototype"/, name: "constructor.prototype injection", severity: "high" },
    { pattern: /"prototype"\s*:/, name: "prototype property injection", severity: "medium" },
    { pattern: /\["__proto__"\]/, name: "__proto__ bracket notation", severity: "high" },
    { pattern: /\.__proto__/, name: "__proto__ dot notation", severity: "high" }
];

var pollutionIndicators = [
    { pattern: /"polluted"\s*:\s*true/i, name: "Pollution probe marker", confidence: "certain" },
    { pattern: /"isAdmin"\s*:\s*true/i, name: "Admin escalation via pollution", confidence: "firm" },
    { pattern: /"role"\s*:\s*"admin"/i, name: "Role escalation indicator", confidence: "tentative" },
    { pattern: /"__proto__"/, name: "__proto__ reflected in response", confidence: "firm" },
    { pattern: /"constructor"/, name: "constructor reflected in response", confidence: "tentative" }
];

var pollutionRequests = {};
var maxTracked = 100;
var trackedCount = 0;

// ========== PASSIVE DETECTION ==========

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
                                " payload in the JSON body. Method: " + (req.method || "unknown") + ".",
                            severity: pollutionPayloadPatterns[p].severity,
                            confidence: "certain",
                            remediation: "Sanitize JSON input by rejecting keys named '__proto__', 'constructor', and 'prototype'. " +
                                "Use Object.create(null) for dictionary objects.",
                            url: url
                        });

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
                    var wasProbed = pollutionRequests[url] !== undefined;

                    if (wasProbed) {
                        issues.push({
                            name: "Server-Side Prototype Pollution Confirmed",
                            detail: "After sending a " + pollutionRequests[url].payload + " payload to " + url +
                                ", the response contains " + pollutionIndicators[ri].name + ".",
                            severity: "high",
                            confidence: pollutionIndicators[ri].confidence,
                            remediation: "Immediately fix the vulnerable merge/extend function. Sanitize all JSON input.",
                            url: url
                        });
                    }
                }
            }

            if (resp.status === 500 && pollutionRequests[url]) {
                issues.push({
                    name: "Prototype Pollution May Have Caused Server Error",
                    detail: "Server returned 500 after prototype pollution payload (" +
                        pollutionRequests[url].payload + ") at " + url + ".",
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
                                        " accepts nested objects. Use 'Test Prototype Pollution' to actively test.",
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

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test Prototype Pollution", "test-sspp");
callbacks.registerContextMenuHandler("test-sspp", function(targetURL, requestData) {
    callbacks.printOutput("\n[SSPP Scanner] === Testing Server-Side Prototype Pollution at " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "POST";
    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var originalBody = (requestData && requestData.body) ? requestData.body : "";
    var findings = [];

    // Ensure we have JSON content type
    var testHeaders = {};
    var hKeys = Object.keys(originalHeaders);
    for (var k = 0; k < hKeys.length; k++) {
        testHeaders[hKeys[k]] = originalHeaders[hKeys[k]];
    }
    testHeaders["Content-Type"] = "application/json";

    // Use POST/PUT/PATCH if original was GET
    if (method === "GET") {
        method = "POST";
        callbacks.printOutput("[SSPP Scanner] Switching from GET to POST for JSON payload testing.");
    }

    // Step 1: Baseline — send original request body or a simple JSON object
    var baseBody = originalBody;
    if (!baseBody || baseBody.length < 2) {
        baseBody = '{"test": "value"}';
    }
    callbacks.printOutput("[SSPP Scanner] Fetching baseline with " + method + "...");
    var baseline = helpers.makeHttpRequest(method, targetURL, testHeaders, baseBody);
    if (!baseline) {
        callbacks.printOutput("[SSPP Scanner] ERROR: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[SSPP Scanner] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Step 2: Test __proto__ pollution payloads
    var canary = "pry_sspp_" + Date.now();
    var pollutionPayloads = [
        {
            name: "__proto__ with canary property",
            body: '{"__proto__": {"' + canary + '": true}}',
            detect: canary
        },
        {
            name: "__proto__ with status override",
            body: '{"__proto__": {"status": 555, "' + canary + '": "polluted"}}',
            detect: canary
        },
        {
            name: "constructor.prototype pollution",
            body: '{"constructor": {"prototype": {"' + canary + '": true}}}',
            detect: canary
        },
        {
            name: "__proto__ admin escalation probe",
            body: '{"__proto__": {"isAdmin": true, "role": "admin", "' + canary + '": true}}',
            detect: canary
        },
        {
            name: "Nested __proto__ in data field",
            body: '{"data": {"__proto__": {"' + canary + '": true}}}',
            detect: canary
        }
    ];

    // If we have the original JSON body, try injecting __proto__ into it
    if (originalBody && originalBody.length > 2) {
        try {
            var parsed = JSON.parse(originalBody);
            if (typeof parsed === "object" && parsed !== null) {
                parsed["__proto__"] = {};
                parsed["__proto__"][canary] = true;
                pollutionPayloads.push({
                    name: "__proto__ injected into original request body",
                    body: JSON.stringify(parsed),
                    detect: canary
                });
            }
        } catch (e) { /* not valid JSON */ }
    }

    for (var pp = 0; pp < pollutionPayloads.length; pp++) {
        var payload = pollutionPayloads[pp];
        callbacks.printOutput("[SSPP Scanner] Testing: " + payload.name + "...");

        var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, payload.body);
        if (!resp) continue;

        var respLen = resp.body ? resp.body.length : 0;
        var statusDiff = resp.status !== baseline.status;
        var lenDiff = Math.abs(respLen - baselineLen);

        // Check if canary appears in response
        var canaryReflected = resp.body && resp.body.indexOf(payload.detect) !== -1;

        // Check for pollution indicators
        var pollutionDetected = false;
        if (resp.body) {
            for (var pi = 0; pi < pollutionIndicators.length; pi++) {
                if (pollutionIndicators[pi].pattern.test(resp.body)) {
                    pollutionDetected = true;
                    break;
                }
            }
        }

        // Check for 500 error (crash from pollution)
        if (resp.status === 500 && baseline.status !== 500) {
            callbacks.printOutput("[SSPP Scanner] FINDING: " + payload.name + " caused HTTP 500!");
            helpers.reportFinding(
                "Prototype Pollution Causes Server Error",
                "high",
                "Sending " + payload.name + " to " + targetURL + " caused an HTTP 500 error " +
                "(baseline was HTTP " + baseline.status + "). This strongly suggests the server is " +
                "vulnerable to prototype pollution.\nPayload: " + payload.body,
                targetURL
            );
            findings.push({ name: payload.name + " (500 error)", severity: "high", url: targetURL });
            continue;
        }

        if (canaryReflected) {
            callbacks.printOutput("[SSPP Scanner] FINDING: Canary property '" + payload.detect + "' reflected in response!");
            helpers.reportFinding(
                "Server-Side Prototype Pollution: Canary Reflected",
                "high",
                "The canary property '" + payload.detect + "' injected via " + payload.name +
                " appeared in the response from " + targetURL + ". This confirms the server processes " +
                "__proto__ properties and the pollution propagates to response objects.\nPayload: " + payload.body,
                targetURL
            );
            findings.push({ name: payload.name + " (canary reflected)", severity: "high", url: targetURL });
            continue;
        }

        if (pollutionDetected) {
            callbacks.printOutput("[SSPP Scanner] FINDING: Pollution indicator detected after " + payload.name);
            helpers.reportFinding(
                "Server-Side Prototype Pollution Indicator",
                "high",
                "After sending " + payload.name + " to " + targetURL + ", the response contained " +
                "prototype pollution indicators. The server may be vulnerable.\nPayload: " + payload.body,
                targetURL
            );
            findings.push({ name: payload.name + " (indicator)", severity: "high", url: targetURL });
            continue;
        }

        if (statusDiff) {
            callbacks.printOutput("[SSPP Scanner] Status changed: " + baseline.status + " => " + resp.status + " for " + payload.name);
            if (resp.status >= 400) {
                callbacks.printOutput("[SSPP Scanner] Server rejected the payload (HTTP " + resp.status + ") — may have input validation.");
            } else {
                findings.push({ name: payload.name + " (status changed)", severity: "medium", url: targetURL });
            }
        } else if (lenDiff > Math.max(20, baselineLen * 0.1)) {
            callbacks.printOutput("[SSPP Scanner] Response size changed significantly: " + baselineLen + " => " + respLen + " for " + payload.name);
        }
    }

    // Step 3: Check if pollution persisted across requests
    if (findings.length > 0) {
        callbacks.printOutput("[SSPP Scanner] Checking if pollution persisted across requests...");
        var checkResp = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
        if (checkResp && checkResp.body && checkResp.body.indexOf(canary) !== -1) {
            callbacks.printOutput("[SSPP Scanner] CRITICAL: Pollution persisted! Canary found in subsequent GET request.");
            helpers.reportFinding(
                "Persistent Server-Side Prototype Pollution",
                "high",
                "Prototype pollution at " + targetURL + " persists across requests. A subsequent GET request " +
                "contained the canary property '" + canary + "'. This affects all users and requests " +
                "processed by the same server instance.",
                targetURL
            );
        }
    }

    callbacks.printOutput("[SSPP Scanner] === Prototype pollution test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[SSPP Scanner] Extension loaded — passive prototype pollution detection + active JSON payload testing");
