// IP Rotate — IP-based rate limiting detection and active IP spoofing testing
// Passive: Tracks response codes, detects rate limiting and WAF blocks.
// Active: Sends requests with X-Forwarded-For variations, detects IP-based rate limiting.

registerExtenderCallbacks({
    extensionName: "IP Rotate",
    extensionDescription: "Detects IP-based rate limiting and actively tests IP spoofing headers for bypass",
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

var endpointTracking = {};
var maxTrackedEndpoints = 500;
var endpointCount = 0;

function getEndpointKey(method, host, path) {
    var qIdx = path.indexOf("?");
    if (qIdx !== -1) {
        path = path.substring(0, qIdx);
    }
    return method + ":" + host + path;
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        // Track on response
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;

        var method = req.method || "GET";
        var host = req.host || "unknown";
        var path = req.path || "/";
        var status = resp.status || 0;
        var url = req.url;

        var key = getEndpointKey(method, host, path);

        if (!endpointTracking[key]) {
            if (endpointCount >= maxTrackedEndpoints) {
                var oldestKey = null;
                var oldestTime = Infinity;
                var trackKeys = Object.keys(endpointTracking);
                for (var tk = 0; tk < trackKeys.length; tk++) {
                    if (endpointTracking[trackKeys[tk]].lastSeen < oldestTime) {
                        oldestTime = endpointTracking[trackKeys[tk]].lastSeen;
                        oldestKey = trackKeys[tk];
                    }
                }
                if (oldestKey) {
                    delete endpointTracking[oldestKey];
                    endpointCount--;
                }
            }
            endpointTracking[key] = {
                statusHistory: [],
                lastSeen: Date.now(),
                blocked: false,
                totalRequests: 0,
                blockedCount: 0
            };
            endpointCount++;
        }

        var tracker = endpointTracking[key];
        tracker.lastSeen = Date.now();
        tracker.totalRequests++;

        tracker.statusHistory.push(status);
        if (tracker.statusHistory.length > 20) {
            tracker.statusHistory.shift();
        }

        var isBlocked = status === 429 || status === 403 || status === 503;

        if (isBlocked) {
            tracker.blockedCount++;

            var hadSuccess = false;
            for (var h = 0; h < tracker.statusHistory.length - 1; h++) {
                var prevStatus = tracker.statusHistory[h];
                if (prevStatus >= 200 && prevStatus < 300) {
                    hadSuccess = true;
                    break;
                }
            }

            if (hadSuccess && !tracker.blocked) {
                tracker.blocked = true;

                var reason = "";
                if (status === 429) {
                    reason = "Rate limited (429)";
                    var retryAfter = getHeader(resp.headers, "Retry-After");
                    if (retryAfter) reason += ", Retry-After: " + retryAfter;
                } else if (status === 403) {
                    reason = "Access forbidden (403) — possible IP block";
                } else if (status === 503) {
                    reason = "Service unavailable (503) — possible WAF block";
                }

                callbacks.printOutput("[IP Rotate] Response changed from 200 to " + status + " at " + url +
                    "\n  Reason: " + reason +
                    "\n  Total requests: " + tracker.totalRequests +
                    "\n  Suggestion: IP rotation may be needed.");
            }
        } else if (status >= 200 && status < 300) {
            if (tracker.blocked) {
                tracker.blocked = false;
                callbacks.printOutput("[IP Rotate] Endpoint " + method + " " + path + " accessible again (HTTP " + status + ").");
            }
        }

        // Detect rate limit headers
        if (resp.headers) {
            var remaining = getHeader(resp.headers, "X-RateLimit-Remaining") ||
                getHeader(resp.headers, "X-Rate-Limit-Remaining") ||
                getHeader(resp.headers, "RateLimit-Remaining");
            var limit = getHeader(resp.headers, "X-RateLimit-Limit") ||
                getHeader(resp.headers, "X-Rate-Limit-Limit") ||
                getHeader(resp.headers, "RateLimit-Limit");

            if (remaining !== null) {
                var remainingNum = parseInt(remaining, 10);
                var limitNum = limit ? parseInt(limit, 10) : 0;

                if (remainingNum <= 5) {
                    callbacks.printOutput("[IP Rotate] Rate limit nearly exhausted at " + url +
                        " (remaining: " + remaining + "/" + (limit || "?") + ").");
                } else if (limitNum > 0 && remainingNum < limitNum * 0.1) {
                    callbacks.printOutput("[IP Rotate] Rate limit below 10% at " + url +
                        " (remaining: " + remaining + "/" + limit + ").");
                }
            }
        }

        // Check for WAF block indicators
        if (isBlocked && resp.body) {
            var bodyLower = resp.body.toLowerCase();
            var wafIndicators = [
                { pattern: "cloudflare", name: "Cloudflare" },
                { pattern: "akamai", name: "Akamai" },
                { pattern: "incapsula", name: "Imperva/Incapsula" },
                { pattern: "sucuri", name: "Sucuri" },
                { pattern: "ddos-guard", name: "DDoS-Guard" },
                { pattern: "captcha", name: "CAPTCHA Challenge" }
            ];

            for (var w = 0; w < wafIndicators.length; w++) {
                if (bodyLower.indexOf(wafIndicators[w].pattern) !== -1) {
                    callbacks.printOutput("[IP Rotate] WAF detected: " + wafIndicators[w].name + " at " + url);
                    break;
                }
            }
        }
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test IP Spoofing Headers", "test-ip-spoof");
callbacks.registerContextMenuHandler("test-ip-spoof", function(targetURL, requestData) {
    callbacks.printOutput("\n[IP Rotate] === Testing IP Spoofing Headers on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Send baseline
    callbacks.printOutput("[IP Rotate] Sending baseline request...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[IP Rotate] Result: Could not reach target.");
        return null;
    }

    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[IP Rotate] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    var ipHeaders = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Originating-IP",
        "True-Client-IP",
        "X-Client-IP",
        "CF-Connecting-IP",
        "X-Custom-IP-Authorization",
        "Forwarded"
    ];

    var testIPs = [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1"
    ];

    var findings = 0;

    for (var i = 0; i < ipHeaders.length; i++) {
        for (var j = 0; j < testIPs.length; j++) {
            var testHeaders = {};
            var hKeys = Object.keys(headers);
            for (var hk = 0; hk < hKeys.length; hk++) {
                testHeaders[hKeys[hk]] = headers[hKeys[hk]];
            }

            var headerValue = testIPs[j];
            if (ipHeaders[i] === "Forwarded") {
                headerValue = "for=" + testIPs[j];
            }
            testHeaders[ipHeaders[i]] = headerValue;

            var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, body);
            if (!resp || !resp.status) continue;

            var respLen = resp.body ? resp.body.length : 0;
            var statusDiff = resp.status !== baseline.status;
            var sizeDiff = Math.abs(respLen - baselineLen) > 100;
            var wasBlocked = baseline.status === 403 || baseline.status === 401 || baseline.status === 429;
            var nowAllowed = resp.status >= 200 && resp.status < 400;

            if (wasBlocked && nowAllowed) {
                callbacks.printOutput("[IP Rotate] FINDING: " + ipHeaders[i] + ": " + headerValue + " -> bypass! " + baseline.status + " -> " + resp.status);
                helpers.reportFinding(
                    "IP-Based Access Control Bypass via " + ipHeaders[i],
                    "high",
                    "Setting '" + ipHeaders[i] + ": " + headerValue + "' changed the response from HTTP " +
                    baseline.status + " to HTTP " + resp.status + " at " + targetURL + ". " +
                    "The server trusts client-supplied IP headers for access control.",
                    targetURL
                );
                findings++;
                break; // Found a bypass for this header, try next header
            } else if (statusDiff) {
                callbacks.printOutput("[IP Rotate] INTERESTING: " + ipHeaders[i] + ": " + headerValue + " -> " + resp.status + " (was " + baseline.status + ")");
                break; // Status changed, report and move to next header
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[IP Rotate] Result: No IP spoofing bypasses detected.");
    } else {
        callbacks.printOutput("[IP Rotate] Result: " + findings + " IP spoofing bypass(es) found.");
    }
    callbacks.printOutput("[IP Rotate] === IP spoofing test complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Detect IP-Based Rate Limiting", "detect-ratelimit");
callbacks.registerContextMenuHandler("detect-ratelimit", function(targetURL, requestData) {
    callbacks.printOutput("\n[IP Rotate] === Detecting IP-Based Rate Limiting on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    callbacks.printOutput("[IP Rotate] Sending 10 rapid requests to detect rate limiting...");

    var statuses = [];
    var rateLimitDetected = false;
    var rateLimitAt = -1;

    for (var i = 0; i < 10; i++) {
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        if (!resp) {
            statuses.push("err");
            continue;
        }

        statuses.push(resp.status);

        // Check for rate limit headers
        if (resp.headers) {
            var remaining = getHeader(resp.headers, "X-RateLimit-Remaining") ||
                getHeader(resp.headers, "X-Rate-Limit-Remaining") ||
                getHeader(resp.headers, "RateLimit-Remaining");

            if (remaining !== null) {
                callbacks.printOutput("[IP Rotate] Request " + (i + 1) + ": HTTP " + resp.status + " (remaining: " + remaining + ")");
            } else {
                callbacks.printOutput("[IP Rotate] Request " + (i + 1) + ": HTTP " + resp.status);
            }
        } else {
            callbacks.printOutput("[IP Rotate] Request " + (i + 1) + ": HTTP " + resp.status);
        }

        if (resp.status === 429) {
            rateLimitDetected = true;
            rateLimitAt = i + 1;
            var retryAfter = (resp.headers) ? getHeader(resp.headers, "Retry-After") : null;
            callbacks.printOutput("[IP Rotate] FINDING: Rate limited (429) after " + rateLimitAt + " requests.");
            if (retryAfter) {
                callbacks.printOutput("[IP Rotate] Retry-After: " + retryAfter);
            }
            helpers.reportFinding(
                "IP-Based Rate Limiting Detected",
                "info",
                "The endpoint " + method + " " + targetURL + " returned HTTP 429 after " + rateLimitAt +
                " rapid requests." + (retryAfter ? " Retry-After: " + retryAfter + "." : "") +
                " This rate limiting may be bypassable with IP rotation headers.",
                targetURL
            );
            break;
        }

        if (resp.status === 503 || resp.status === 403) {
            if (i > 0 && statuses[i - 1] !== resp.status) {
                callbacks.printOutput("[IP Rotate] FINDING: Status changed to " + resp.status + " after " + (i + 1) + " requests — possible rate limiting.");
                rateLimitDetected = true;
                break;
            }
        }
    }

    callbacks.printOutput("[IP Rotate] Status sequence: " + statuses.join(", "));
    if (!rateLimitDetected) {
        callbacks.printOutput("[IP Rotate] Result: No rate limiting detected after 10 rapid requests.");
    }
    callbacks.printOutput("[IP Rotate] === Rate limiting detection complete ===\n");
    return null;
});

callbacks.printOutput("[IP Rotate] Extension loaded — monitoring for IP-based rate limiting and access control");
