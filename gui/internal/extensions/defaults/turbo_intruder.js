// Turbo Intruder — Race condition opportunity detection
// Detects endpoints susceptible to race conditions and suggests parallel request testing.

registerExtenderCallbacks({
    extensionName: "Turbo Intruder",
    extensionDescription: "Detects race condition opportunities by identifying state-changing endpoints and rate limiting patterns",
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

var stateChangingPaths = [
    { pattern: /\/transfer/i, action: "money transfer" },
    { pattern: /\/checkout/i, action: "checkout/payment" },
    { pattern: /\/vote/i, action: "voting" },
    { pattern: /\/like/i, action: "like/upvote" },
    { pattern: /\/follow/i, action: "follow/subscribe" },
    { pattern: /\/redeem/i, action: "coupon/code redemption" },
    { pattern: /\/apply[-_]?coupon/i, action: "coupon application" },
    { pattern: /\/withdraw/i, action: "withdrawal" },
    { pattern: /\/purchase/i, action: "purchase" },
    { pattern: /\/order/i, action: "order placement" },
    { pattern: /\/claim/i, action: "reward claiming" },
    { pattern: /\/register/i, action: "registration" },
    { pattern: /\/signup/i, action: "signup" },
    { pattern: /\/invite/i, action: "invitation" },
    { pattern: /\/confirm/i, action: "confirmation" },
    { pattern: /\/approve/i, action: "approval" },
    { pattern: /\/send/i, action: "send operation" },
    { pattern: /\/pay/i, action: "payment" },
    { pattern: /\/deposit/i, action: "deposit" },
    { pattern: /\/unsubscribe/i, action: "unsubscribe" }
];

var rateLimitHeaders = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-Rate-Limit-Limit",
    "X-Rate-Limit-Remaining",
    "X-Rate-Limit-Reset",
    "RateLimit-Limit",
    "RateLimit-Remaining",
    "RateLimit-Reset",
    "Retry-After"
];

var csrfPatterns = [
    /csrf[_\-]?token/i,
    /xsrf[_\-]?token/i,
    /_token/i,
    /authenticity[_\-]?token/i,
    /anti[_\-]?forgery/i,
    /__RequestVerificationToken/i
];

var seenEndpoints = {};

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (req.method !== "POST" && req.method !== "PUT" && req.method !== "PATCH") return;

        var url = req.url;
        var path = req.path || "";

        // Deduplicate by method + path
        var endpointKey = req.method + ":" + path;
        if (seenEndpoints[endpointKey]) return;

        var findings = [];

        // Check for state-changing endpoints
        for (var i = 0; i < stateChangingPaths.length; i++) {
            if (stateChangingPaths[i].pattern.test(path)) {
                seenEndpoints[endpointKey] = true;

                findings.push({
                    type: "state_change",
                    action: stateChangingPaths[i].action,
                    method: req.method,
                    path: path
                });
                break;
            }
        }

        if (findings.length === 0) return;

        // Check for CSRF tokens in body that might be bypassable with timing
        var hasCsrf = false;
        if (req.body) {
            for (var c = 0; c < csrfPatterns.length; c++) {
                if (csrfPatterns[c].test(req.body)) {
                    hasCsrf = true;
                    break;
                }
            }
        }

        for (var f = 0; f < findings.length; f++) {
            var msg = "[Turbo Intruder] Race condition candidate: " + findings[f].method + " " + findings[f].path +
                " (" + findings[f].action + ")";
            if (hasCsrf) {
                msg += " [CSRF token present - test timing-based bypass]";
            }
            msg += "\n  Suggestion: Send 10-20 parallel requests to test for race conditions.";
            msg += "\n  Look for: duplicate transactions, balance inconsistencies, or multiple redemptions.";
            callbacks.printOutput(msg);
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;

        var url = req.url;
        var path = req.path || "";

        // Check for rate limiting headers
        var rateLimitFound = [];
        if (resp.headers) {
            for (var r = 0; r < rateLimitHeaders.length; r++) {
                var value = getHeader(resp.headers, rateLimitHeaders[r]);
                if (value) {
                    rateLimitFound.push(rateLimitHeaders[r] + ": " + value);
                }
            }
        }

        if (rateLimitFound.length > 0) {
            var remaining = getHeader(resp.headers, "X-RateLimit-Remaining") ||
                getHeader(resp.headers, "X-Rate-Limit-Remaining") ||
                getHeader(resp.headers, "RateLimit-Remaining");

            if (remaining && parseInt(remaining, 10) < 10) {
                callbacks.printOutput("[Turbo Intruder] Rate limit nearly exhausted at " + url +
                    " (remaining: " + remaining + "). Headers: " + rateLimitFound.join(", "));
            }
        }

        // Detect 429 Too Many Requests
        if (resp.status === 429) {
            var retryAfter = getHeader(resp.headers, "Retry-After") || "unknown";
            callbacks.printOutput("[Turbo Intruder] Rate limited (429) at " + url +
                ". Retry-After: " + retryAfter + ". This endpoint has rate limiting that may be bypassable with race conditions.");
        }
    }
});

callbacks.addContextMenuItem("Detect Race Condition Opportunities", "scan");
callbacks.addContextMenuItem("Send High-Speed Attack", "turbo-attack");
callbacks.printOutput("[Turbo Intruder] Extension loaded — monitoring for race condition opportunities across " + stateChangingPaths.length + " endpoint patterns");
