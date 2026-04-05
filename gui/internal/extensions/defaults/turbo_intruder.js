// Turbo Intruder — Race condition detection and active high-speed testing
// Passive: Detects state-changing endpoints susceptible to race conditions.
// Active: Sends rapid parallel requests to test for race conditions.

registerExtenderCallbacks({
    extensionName: "Turbo Intruder",
    extensionDescription: "Detects race condition opportunities and actively sends rapid parallel requests to test them",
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

        var endpointKey = req.method + ":" + path;
        if (seenEndpoints[endpointKey]) return;

        var findings = [];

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
            callbacks.printOutput(msg);
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;

        var url = req.url;

        // Check for rate limiting headers
        if (resp.headers) {
            var remaining = getHeader(resp.headers, "X-RateLimit-Remaining") ||
                getHeader(resp.headers, "X-Rate-Limit-Remaining") ||
                getHeader(resp.headers, "RateLimit-Remaining");

            if (remaining && parseInt(remaining, 10) < 10) {
                callbacks.printOutput("[Turbo Intruder] Rate limit low at " + url + " (remaining: " + remaining + ")");
            }
        }

        if (resp.status === 429) {
            var retryAfter = getHeader(resp.headers, "Retry-After") || "unknown";
            callbacks.printOutput("[Turbo Intruder] Rate limited (429) at " + url + ". Retry-After: " + retryAfter);
        }
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Send High-Speed Attack", "turbo-attack");
callbacks.registerContextMenuHandler("turbo-attack", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === High-Speed Race Condition Test on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "POST";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    var PARALLEL_REQUESTS = 15;

    // Send baseline first
    callbacks.printOutput("[Turbo Intruder] Sending baseline request...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Turbo Intruder] Result: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Turbo Intruder] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Send rapid requests
    callbacks.printOutput("[Turbo Intruder] Sending " + PARALLEL_REQUESTS + " rapid requests...");
    var results = [];
    var statusCounts = {};

    for (var i = 0; i < PARALLEL_REQUESTS; i++) {
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        if (resp) {
            results.push({
                index: i + 1,
                status: resp.status,
                length: resp.body ? resp.body.length : 0
            });

            var statusKey = String(resp.status);
            if (!statusCounts[statusKey]) statusCounts[statusKey] = 0;
            statusCounts[statusKey]++;

            callbacks.printOutput("[Turbo Intruder] Request " + (i + 1) + ": HTTP " + resp.status + " (" + (resp.body ? resp.body.length : 0) + " bytes)");
        } else {
            callbacks.printOutput("[Turbo Intruder] Request " + (i + 1) + ": No response");
        }
    }

    // Analyze results
    callbacks.printOutput("\n[Turbo Intruder] === Results Analysis ===");
    var statusKeys = Object.keys(statusCounts);
    callbacks.printOutput("[Turbo Intruder] Status distribution:");
    for (var sk = 0; sk < statusKeys.length; sk++) {
        callbacks.printOutput("  HTTP " + statusKeys[sk] + ": " + statusCounts[statusKeys[sk]] + " response(s)");
    }

    // Check for race condition indicators
    var uniqueStatuses = statusKeys.length;
    var allSuccess = results.length > 0;
    for (var r = 0; r < results.length; r++) {
        if (results[r].status < 200 || results[r].status >= 400) {
            allSuccess = false;
            break;
        }
    }

    // Check for response length variations (might indicate different outcomes)
    var lengths = [];
    for (var rl = 0; rl < results.length; rl++) {
        lengths.push(results[rl].length);
    }
    var uniqueLengths = {};
    for (var ul = 0; ul < lengths.length; ul++) {
        uniqueLengths[String(lengths[ul])] = true;
    }
    var lengthVariation = Object.keys(uniqueLengths).length;

    if (allSuccess && results.length === PARALLEL_REQUESTS) {
        callbacks.printOutput("[Turbo Intruder] FINDING: All " + PARALLEL_REQUESTS + " requests returned success status!");
        callbacks.printOutput("[Turbo Intruder] If this is a state-changing endpoint (payment, coupon, vote), multiple successful responses indicate a race condition.");
        helpers.reportFinding(
            "Potential Race Condition",
            "medium",
            "Sending " + PARALLEL_REQUESTS + " rapid requests to " + method + " " + targetURL +
            " all returned success status codes. If this is a state-changing operation " +
            "(payment, coupon redemption, voting), this may indicate a race condition vulnerability. " +
            "Status distribution: " + statusKeys.map(function(k) { return "HTTP " + k + ": " + statusCounts[k]; }).join(", ") +
            ". Response length variations: " + lengthVariation + " unique sizes.",
            targetURL
        );
    }

    if (uniqueStatuses > 1) {
        callbacks.printOutput("[Turbo Intruder] Multiple status codes seen — possible rate limiting or inconsistent handling.");
    }

    if (lengthVariation > 2) {
        callbacks.printOutput("[Turbo Intruder] INTERESTING: " + lengthVariation + " different response sizes — responses differ, investigate manually.");
    }

    // Check if rate limiting kicked in
    if (statusCounts["429"]) {
        callbacks.printOutput("[Turbo Intruder] Rate limiting detected (" + statusCounts["429"] + " x 429 responses).");
    }

    callbacks.printOutput("[Turbo Intruder] === High-speed attack complete ===\n");
    return null;
});

callbacks.printOutput("[Turbo Intruder] Extension loaded — monitoring for race condition opportunities across " + stateChangingPaths.length + " endpoint patterns");
