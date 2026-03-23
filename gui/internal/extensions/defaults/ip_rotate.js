// IP Rotate — IP-based rate limiting and access control detection
// Tracks response codes per endpoint and detects when IP rotation might be needed.

registerExtenderCallbacks({
    extensionName: "IP Rotate",
    extensionDescription: "Detects IP-based rate limiting and access control by tracking response code changes per endpoint",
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

var endpointTracking = {};
var maxTrackedEndpoints = 500;
var endpointCount = 0;

function getEndpointKey(method, host, path) {
    // Normalize path by removing query params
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

        // Initialize tracking for new endpoint
        if (!endpointTracking[key]) {
            if (endpointCount >= maxTrackedEndpoints) {
                // Evict oldest entry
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

        // Keep last 20 status codes
        tracker.statusHistory.push(status);
        if (tracker.statusHistory.length > 20) {
            tracker.statusHistory.shift();
        }

        // Detect transition from success to blocked
        var isBlocked = status === 429 || status === 403 || status === 503;

        if (isBlocked) {
            tracker.blockedCount++;

            // Check if previous responses were successful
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
                    reason = "Rate limited (429 Too Many Requests)";
                    var retryAfter = getHeader(resp.headers, "Retry-After");
                    if (retryAfter) {
                        reason += ", Retry-After: " + retryAfter;
                    }
                } else if (status === 403) {
                    reason = "Access forbidden (403) — possible IP block";
                } else if (status === 503) {
                    reason = "Service unavailable (503) — possible WAF block";
                }

                callbacks.printOutput("[IP Rotate] Response changed from 200 to " + status + " at " + url +
                    "\n  Reason: " + reason +
                    "\n  Total requests to endpoint: " + tracker.totalRequests +
                    "\n  Blocked count: " + tracker.blockedCount +
                    "\n  Suggestion: IP rotation may be needed for continued testing of this endpoint.");
            }
        } else if (status >= 200 && status < 300) {
            // Reset blocked state if we get a success again
            if (tracker.blocked) {
                tracker.blocked = false;
                callbacks.printOutput("[IP Rotate] Endpoint " + method + " " + path + " on " + host +
                    " is accessible again (status: " + status + ").");
            }
        }

        // Detect rate limit headers indicating approaching limits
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
                        " (remaining: " + remaining + "/" + (limit || "?") + "). Rotate IP or pause requests.");
                } else if (limitNum > 0 && remainingNum < limitNum * 0.1) {
                    callbacks.printOutput("[IP Rotate] Rate limit below 10% at " + url +
                        " (remaining: " + remaining + "/" + limit + ").");
                }
            }
        }

        // Check for Cloudflare/WAF block indicators in body
        if (isBlocked && resp.body) {
            var bodyLower = resp.body.toLowerCase();
            var wafIndicators = [
                { pattern: "cloudflare", name: "Cloudflare" },
                { pattern: "akamai", name: "Akamai" },
                { pattern: "incapsula", name: "Imperva/Incapsula" },
                { pattern: "sucuri", name: "Sucuri" },
                { pattern: "ddos-guard", name: "DDoS-Guard" },
                { pattern: "access denied", name: "Generic WAF" },
                { pattern: "blocked", name: "Generic Block" },
                { pattern: "captcha", name: "CAPTCHA Challenge" }
            ];

            for (var w = 0; w < wafIndicators.length; w++) {
                if (bodyLower.indexOf(wafIndicators[w].pattern) !== -1) {
                    callbacks.printOutput("[IP Rotate] WAF detected: " + wafIndicators[w].name + " at " + url +
                        ". IP rotation or rate adjustment recommended.");
                    break;
                }
            }
        }
    }
});

callbacks.addContextMenuItem("Detect IP-Based Rate Limiting", "scan");
callbacks.addContextMenuItem("Test IP Spoofing Headers", "test-ip-spoof");
callbacks.printOutput("[IP Rotate] Extension loaded — monitoring for IP-based rate limiting and access control");
