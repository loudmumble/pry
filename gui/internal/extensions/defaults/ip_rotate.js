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

// ========== PARSE RATE LIMIT HEADERS ==========

callbacks.addContextMenuItem("Display Rate Limit Details", "show-ratelimit");
callbacks.registerContextMenuHandler("show-ratelimit", function(targetURL, requestData) {
    callbacks.printOutput("\n[IP Rotate] === Rate Limit Header Analysis for " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!resp || !resp.headers) {
        callbacks.printOutput("[IP Rotate] Result: No response or no headers.");
        return null;
    }

    callbacks.printOutput("[IP Rotate] Response: HTTP " + resp.status);

    // Standard rate limit headers (IETF draft + common implementations)
    var rateLimitHeaders = [
        { name: "RateLimit-Limit", desc: "Maximum requests allowed in window" },
        { name: "RateLimit-Remaining", desc: "Requests remaining in current window" },
        { name: "RateLimit-Reset", desc: "Seconds until rate limit resets" },
        { name: "RateLimit-Policy", desc: "Rate limit policy definition" },
        { name: "X-RateLimit-Limit", desc: "Maximum requests allowed (non-standard)" },
        { name: "X-RateLimit-Remaining", desc: "Requests remaining (non-standard)" },
        { name: "X-RateLimit-Reset", desc: "Reset time (non-standard)" },
        { name: "X-Rate-Limit-Limit", desc: "Maximum requests (hyphenated variant)" },
        { name: "X-Rate-Limit-Remaining", desc: "Remaining requests (hyphenated variant)" },
        { name: "X-Rate-Limit-Reset", desc: "Reset time (hyphenated variant)" },
        { name: "Retry-After", desc: "Seconds (or date) to wait before retrying" },
        { name: "X-Retry-After", desc: "Custom retry-after header" },
        { name: "X-Rate-Limit-Request-Forwarded-For", desc: "Rate limit based on forwarded IP" },
        { name: "X-Rate-Limit-Request-Remote-Addr", desc: "Rate limit based on remote address" }
    ];

    var foundHeaders = [];
    for (var rh = 0; rh < rateLimitHeaders.length; rh++) {
        var val = getHeader(resp.headers, rateLimitHeaders[rh].name);
        if (val !== null) {
            callbacks.printOutput("[IP Rotate]   " + rateLimitHeaders[rh].name + ": " + val);
            callbacks.printOutput("    (" + rateLimitHeaders[rh].desc + ")");
            foundHeaders.push(rateLimitHeaders[rh].name + ": " + val);
        }
    }

    // Parse and interpret the values
    var limit = getHeader(resp.headers, "RateLimit-Limit") ||
                getHeader(resp.headers, "X-RateLimit-Limit") ||
                getHeader(resp.headers, "X-Rate-Limit-Limit");
    var remaining = getHeader(resp.headers, "RateLimit-Remaining") ||
                    getHeader(resp.headers, "X-RateLimit-Remaining") ||
                    getHeader(resp.headers, "X-Rate-Limit-Remaining");
    var reset = getHeader(resp.headers, "RateLimit-Reset") ||
                getHeader(resp.headers, "X-RateLimit-Reset") ||
                getHeader(resp.headers, "X-Rate-Limit-Reset");
    var retryAfter = getHeader(resp.headers, "Retry-After");

    if (limit && remaining) {
        var limitNum = parseInt(limit, 10);
        var remainingNum = parseInt(remaining, 10);
        var usedNum = limitNum - remainingNum;
        var percentUsed = Math.round((usedNum / limitNum) * 100);

        callbacks.printOutput("\n[IP Rotate] Rate Limit Summary:");
        callbacks.printOutput("  Limit: " + limitNum + " requests per window");
        callbacks.printOutput("  Used: " + usedNum + " (" + percentUsed + "%)");
        callbacks.printOutput("  Remaining: " + remainingNum);

        if (reset) {
            var resetNum = parseInt(reset, 10);
            if (resetNum > 1000000000) {
                // Unix timestamp
                var resetDate = new Date(resetNum * 1000);
                callbacks.printOutput("  Resets at: " + resetDate.toISOString());
                var nowSec = Math.floor(Date.now() / 1000);
                var secsUntilReset = resetNum - nowSec;
                if (secsUntilReset > 0) {
                    callbacks.printOutput("  Time until reset: " + secsUntilReset + " seconds");
                }
            } else {
                callbacks.printOutput("  Resets in: " + resetNum + " seconds");
            }
        }

        // Calculate safe request rate
        if (reset) {
            var windowSec = parseInt(reset, 10);
            if (windowSec <= 0 || windowSec > 1000000000) windowSec = 60;
            var safeRate = Math.floor(remainingNum / Math.max(windowSec, 1));
            callbacks.printOutput("  Safe request rate: ~" + safeRate + " requests/second");
            callbacks.printOutput("  Recommended delay: " + (safeRate > 0 ? Math.ceil(1000 / safeRate) : "N/A") + "ms between requests");
        }
    }

    if (retryAfter) {
        callbacks.printOutput("\n[IP Rotate] Retry-After: " + retryAfter);
        var retryNum = parseInt(retryAfter, 10);
        if (!isNaN(retryNum)) {
            callbacks.printOutput("  Wait " + retryNum + " seconds before next request.");
        } else {
            callbacks.printOutput("  Wait until: " + retryAfter);
        }
    }

    if (foundHeaders.length === 0) {
        callbacks.printOutput("[IP Rotate] No rate limit headers found in response.");
        callbacks.printOutput("[IP Rotate] The endpoint may use rate limiting without advertising it in headers,");
        callbacks.printOutput("[IP Rotate] or may not have rate limiting at all.");
    } else {
        helpers.reportFinding(
            "Rate Limit Headers Detected",
            "info",
            "Rate limit headers found at " + targetURL + ":\n\n" + foundHeaders.join("\n") +
            (limit && remaining ? "\n\nLimit: " + limit + ", Remaining: " + remaining + ", Reset: " + (reset || "unknown") : ""),
            targetURL
        );
    }

    callbacks.printOutput("[IP Rotate] === Rate limit header analysis complete ===\n");
    return null;
});

// ========== ADAPTIVE DELAY RATE LIMIT BYPASS ==========

callbacks.addContextMenuItem("Adaptive Delay Test (429 Recovery)", "adaptive-delay");
callbacks.registerContextMenuHandler("adaptive-delay", function(targetURL, requestData) {
    callbacks.printOutput("\n[IP Rotate] === Adaptive Delay Test on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Phase 1: Send rapid requests until we hit 429
    callbacks.printOutput("[IP Rotate] Phase 1: Rapid requests to trigger rate limiting...");

    var hitRateLimit = false;
    var requestCount = 0;
    var maxRequests = 20;
    var lastStatus = 0;

    for (var i = 0; i < maxRequests; i++) {
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        requestCount++;
        if (!resp) continue;
        lastStatus = resp.status;

        if (resp.status === 429) {
            hitRateLimit = true;
            callbacks.printOutput("[IP Rotate] Rate limited after " + requestCount + " requests (HTTP 429).");

            // Parse Retry-After
            var retryAfter = resp.headers ? getHeader(resp.headers, "Retry-After") : null;
            if (retryAfter) {
                callbacks.printOutput("[IP Rotate] Retry-After: " + retryAfter);
            }

            // Parse all RateLimit-* headers
            var rlHeaders = ["RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset",
                            "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"];
            for (var rl = 0; rl < rlHeaders.length; rl++) {
                var rlVal = resp.headers ? getHeader(resp.headers, rlHeaders[rl]) : null;
                if (rlVal !== null) {
                    callbacks.printOutput("[IP Rotate]   " + rlHeaders[rl] + ": " + rlVal);
                }
            }
            break;
        }

        callbacks.printOutput("[IP Rotate] Request " + requestCount + ": HTTP " + resp.status);
    }

    if (!hitRateLimit) {
        callbacks.printOutput("[IP Rotate] No rate limiting triggered after " + requestCount + " requests.");
        callbacks.printOutput("[IP Rotate] Result: Endpoint does not appear to enforce rate limiting.");
        callbacks.printOutput("[IP Rotate] === Adaptive delay test complete ===\n");
        return null;
    }

    // Phase 2: Adaptive recovery — send requests with increasing delay
    callbacks.printOutput("\n[IP Rotate] Phase 2: Adaptive delay recovery...");
    callbacks.printOutput("[IP Rotate] Sending requests with increasing intervals to find minimum safe delay...");

    var recovered = false;
    var recoveryAttempt = 0;
    var maxRecoveryAttempts = 5;

    // Each attempt we wait progressively longer by making more HEAD requests as delay
    for (var attempt = 0; attempt < maxRecoveryAttempts; attempt++) {
        recoveryAttempt++;

        // Use HEAD requests as a time delay mechanism (each takes network round-trip time)
        var delayRequests = (attempt + 1) * 2; // 2, 4, 6, 8, 10 head requests as delay
        for (var dr = 0; dr < delayRequests; dr++) {
            helpers.makeHttpRequest("HEAD", targetURL, headers, "");
        }

        var recoveryResp = helpers.makeHttpRequest(method, targetURL, headers, body);
        if (recoveryResp && recoveryResp.status !== 429) {
            recovered = true;
            callbacks.printOutput("[IP Rotate] Recovered after ~" + (delayRequests * 2) + " delay iterations: HTTP " + recoveryResp.status);
            callbacks.printOutput("[IP Rotate] Minimum delay that works: approximately " + delayRequests + " round-trips between requests.");
            break;
        } else {
            callbacks.printOutput("[IP Rotate] Attempt " + recoveryAttempt + ": Still rate limited after " + delayRequests + " delay iterations.");
        }
    }

    if (recovered) {
        helpers.reportFinding(
            "Rate Limit Recovery Profile",
            "info",
            "Rate limiting at " + targetURL + " triggered after " + requestCount + " rapid requests. " +
            "Recovery achieved after adaptive delay of approximately " + (recoveryAttempt * 2) + " round-trip intervals. " +
            "This profile can be used to calibrate intruder/scanner throttling.",
            targetURL
        );
    } else {
        callbacks.printOutput("[IP Rotate] Could not recover within " + maxRecoveryAttempts + " attempts.");
        callbacks.printOutput("[IP Rotate] Rate limit window may be longer — consider waiting several minutes.");
    }

    callbacks.printOutput("[IP Rotate] === Adaptive delay test complete ===\n");
    return null;
});

// ========== SIMULTANEOUS MULTI-HEADER IP SPOOFING ==========

callbacks.addContextMenuItem("Test Combined IP Headers", "test-combined-ip");
callbacks.registerContextMenuHandler("test-combined-ip", function(targetURL, requestData) {
    callbacks.printOutput("\n[IP Rotate] === Testing Combined IP Header Spoofing on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Baseline
    callbacks.printOutput("[IP Rotate] Sending baseline request...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[IP Rotate] Result: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[IP Rotate] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    var findings = 0;

    // Test combining multiple IP headers simultaneously
    var testCombinations = [
        {
            name: "Localhost (127.0.0.1) — all headers",
            ip: "127.0.0.1",
            forwarded: "for=127.0.0.1"
        },
        {
            name: "Internal 10.x (10.0.0.1) — all headers",
            ip: "10.0.0.1",
            forwarded: "for=10.0.0.1"
        },
        {
            name: "Internal 192.168.x (192.168.1.1) — all headers",
            ip: "192.168.1.1",
            forwarded: "for=192.168.1.1"
        },
        {
            name: "IPv6 loopback (::1) — all headers",
            ip: "::1",
            forwarded: "for=\"[::1]\""
        },
        {
            name: "Localhost variations (127.0.0.2) — all headers",
            ip: "127.0.0.2",
            forwarded: "for=127.0.0.2"
        },
        {
            name: "0.0.0.0 — all headers",
            ip: "0.0.0.0",
            forwarded: "for=0.0.0.0"
        }
    ];

    var allIpHeaders = [
        "X-Forwarded-For",
        "X-Real-IP",
        "True-Client-IP",
        "X-Client-IP",
        "X-Originating-IP",
        "CF-Connecting-IP",
        "X-Custom-IP-Authorization",
        "X-Azure-ClientIP",
        "Fastly-Client-IP",
        "X-Cluster-Client-IP"
    ];

    for (var tc = 0; tc < testCombinations.length; tc++) {
        var combo = testCombinations[tc];
        callbacks.printOutput("\n[IP Rotate] Testing: " + combo.name);

        // Build headers with ALL IP headers set simultaneously
        var testHeaders = {};
        var hKeys = Object.keys(headers);
        for (var hk = 0; hk < hKeys.length; hk++) {
            testHeaders[hKeys[hk]] = headers[hKeys[hk]];
        }

        for (var ih = 0; ih < allIpHeaders.length; ih++) {
            testHeaders[allIpHeaders[ih]] = combo.ip;
        }
        testHeaders["Forwarded"] = combo.forwarded;

        var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, body);
        if (!resp || !resp.status) {
            callbacks.printOutput("[IP Rotate]   No response.");
            continue;
        }

        var respLen = resp.body ? resp.body.length : 0;
        callbacks.printOutput("[IP Rotate]   Result: HTTP " + resp.status + " (" + respLen + " bytes)");

        var wasBlocked = baseline.status === 403 || baseline.status === 401 || baseline.status === 429;
        var nowAllowed = resp.status >= 200 && resp.status < 400;

        if (wasBlocked && nowAllowed) {
            callbacks.printOutput("[IP Rotate]   FINDING: Combined IP headers bypassed access control!");
            callbacks.printOutput("[IP Rotate]   " + baseline.status + " -> " + resp.status);
            helpers.reportFinding(
                "Access Control Bypass via Combined IP Headers (" + combo.ip + ")",
                "high",
                "Setting ALL IP spoofing headers simultaneously to " + combo.ip + " bypassed access control at " + targetURL + ". " +
                "Baseline: HTTP " + baseline.status + ", With combined headers: HTTP " + resp.status + ". " +
                "Headers set: " + allIpHeaders.join(", ") + " + Forwarded. " +
                "The server trusts one or more client-supplied IP headers for access control decisions.",
                targetURL
            );
            findings++;
        } else if (resp.status !== baseline.status) {
            callbacks.printOutput("[IP Rotate]   INTERESTING: Status changed from " + baseline.status + " to " + resp.status);
        }

        // Also compare body content for same-status responses
        if (resp.status === baseline.status && resp.status >= 200 && resp.status < 400) {
            var contentDiff = Math.abs(respLen - baselineLen);
            if (contentDiff > 500) {
                callbacks.printOutput("[IP Rotate]   INTERESTING: Body size differs by " + contentDiff + " bytes — IP headers may affect content.");
            }
        }
    }

    // Test: individual headers to narrow down which one works
    if (findings > 0) {
        callbacks.printOutput("\n[IP Rotate] Narrowing down effective headers...");
        for (var sh = 0; sh < allIpHeaders.length; sh++) {
            var singleHeaders = {};
            var shKeys = Object.keys(headers);
            for (var shk = 0; shk < shKeys.length; shk++) {
                singleHeaders[shKeys[shk]] = headers[shKeys[shk]];
            }
            singleHeaders[allIpHeaders[sh]] = "127.0.0.1";

            var singleResp = helpers.makeHttpRequest(method, targetURL, singleHeaders, body);
            if (singleResp && singleResp.status >= 200 && singleResp.status < 400 &&
                (baseline.status === 403 || baseline.status === 401 || baseline.status === 429)) {
                callbacks.printOutput("[IP Rotate]   " + allIpHeaders[sh] + " alone causes bypass (HTTP " + singleResp.status + ")");
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("\n[IP Rotate] Result: No access control bypass via combined IP headers.");
    } else {
        callbacks.printOutput("\n[IP Rotate] Result: " + findings + " bypass(es) via combined IP headers.");
    }
    callbacks.printOutput("[IP Rotate] === Combined IP header test complete ===\n");
    return null;
});

callbacks.printOutput("[IP Rotate] Extension loaded — monitoring for IP-based rate limiting, adaptive delay, combined header spoofing");
