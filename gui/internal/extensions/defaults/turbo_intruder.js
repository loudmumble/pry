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

// ========== NEW: Race — Configurable Parallel Count ==========

callbacks.addContextMenuItem("Race — Custom Count (5/10/20/50)", "turbo-custom");
callbacks.registerContextMenuHandler("turbo-custom", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Configurable Race Test ===");
    var counts = [5, 10, 20, 50];
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    for (var ci = 0; ci < counts.length; ci++) {
        var n = counts[ci];
        callbacks.printOutput("[Turbo Intruder] --- Sending " + n + " parallel requests ---");
        var successes = 0;
        var times = [];
        for (var i = 0; i < n; i++) {
            var start = Date.now();
            var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
            var elapsed = Date.now() - start;
            times.push(elapsed);
            if (resp && resp.status >= 200 && resp.status < 400) successes++;
        }
        // Statistics
        var sum = 0; for (var t = 0; t < times.length; t++) sum += times[t];
        var mean = sum / times.length;
        var variance = 0; for (var v = 0; v < times.length; v++) variance += (times[v] - mean) * (times[v] - mean);
        var stddev = Math.sqrt(variance / times.length);
        var minT = Math.min.apply(null, times);
        var maxT = Math.max.apply(null, times);

        callbacks.printOutput("[Turbo Intruder] " + n + " requests: " + successes + " success, mean=" + Math.round(mean) + "ms, stddev=" + Math.round(stddev) + "ms, min=" + minT + "ms, max=" + maxT + "ms");

        if (successes === n) {
            helpers.reportFinding("Race Condition: " + n + "x Parallel Success", "medium",
                "All " + n + " parallel requests to " + method + " " + targetURL + " succeeded. " +
                "Response time: mean=" + Math.round(mean) + "ms, stddev=" + Math.round(stddev) + "ms. " +
                "If this is a state-changing endpoint, this indicates a race condition.", targetURL);
        }
    }
    callbacks.printOutput("[Turbo Intruder] === Custom race test complete ===\n");
    return null;
});

// ========== NEW: Race — Duplicate Registration Template ==========

callbacks.addContextMenuItem("Race — Duplicate Registration", "turbo-dupe-reg");
callbacks.registerContextMenuHandler("turbo-dupe-reg", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Duplicate Registration Race Test ===");
    callbacks.printOutput("[Turbo Intruder] Sending 10 identical registration requests simultaneously...");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    var created = 0;
    var errors = 0;
    var statuses = {};
    for (var i = 0; i < 10; i++) {
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        if (resp) {
            var sk = String(resp.status);
            if (!statuses[sk]) statuses[sk] = 0;
            statuses[sk]++;
            if (resp.status >= 200 && resp.status < 300) created++;
            if (resp.status >= 400) errors++;
        }
    }
    var statusStr = Object.keys(statuses).map(function(k) { return "HTTP " + k + ": " + statuses[k]; }).join(", ");
    callbacks.printOutput("[Turbo Intruder] Results: " + created + " created, " + errors + " errors. Status: " + statusStr);

    if (created > 1) {
        helpers.reportFinding("Race Condition: Duplicate Registration", "high",
            created + " out of 10 parallel registration requests succeeded at " + targetURL +
            ". Expected: only 1 should succeed if uniqueness is enforced. Status distribution: " + statusStr, targetURL);
    }
    callbacks.printOutput("[Turbo Intruder] === Duplicate registration test complete ===\n");
    return null;
});

// ========== NEW: Race — Double Spend Template ==========

callbacks.addContextMenuItem("Race — Double Spend", "turbo-double-spend");
callbacks.registerContextMenuHandler("turbo-double-spend", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Double Spend Race Test ===");
    callbacks.printOutput("[Turbo Intruder] Sending 10 identical payment/redemption requests...");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    var successes = 0;
    var results = [];
    for (var i = 0; i < 10; i++) {
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        if (resp) {
            results.push({ status: resp.status, length: resp.body ? resp.body.length : 0 });
            if (resp.status >= 200 && resp.status < 300) successes++;
        }
    }
    callbacks.printOutput("[Turbo Intruder] " + successes + "/10 requests returned success.");
    for (var r = 0; r < results.length; r++) {
        callbacks.printOutput("[Turbo Intruder]   #" + (r + 1) + ": HTTP " + results[r].status + " (" + results[r].length + " bytes)");
    }

    if (successes > 1) {
        helpers.reportFinding("Race Condition: Double Spend", "high",
            successes + " out of 10 parallel requests to " + targetURL + " succeeded. " +
            "If this is a financial operation (payment, coupon, transfer), multiple successes indicate a double-spend race condition.", targetURL);
    }
    callbacks.printOutput("[Turbo Intruder] === Double spend test complete ===\n");
    return null;
});

// ========== NEW: Response Time Statistics ==========

callbacks.addContextMenuItem("Response Time Analysis", "turbo-timing");
callbacks.registerContextMenuHandler("turbo-timing", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Response Time Analysis ===");
    var method = (requestData && requestData.method) || "GET";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    var times = [];
    var N = 20;
    callbacks.printOutput("[Turbo Intruder] Sending " + N + " sequential requests to measure timing...");
    for (var i = 0; i < N; i++) {
        var start = Date.now();
        helpers.makeHttpRequest(method, targetURL, headers, body);
        var elapsed = Date.now() - start;
        times.push(elapsed);
    }

    var sum = 0; for (var t = 0; t < times.length; t++) sum += times[t];
    var mean = sum / times.length;
    var variance = 0; for (var v = 0; v < times.length; v++) variance += (times[v] - mean) * (times[v] - mean);
    var stddev = Math.sqrt(variance / times.length);
    times.sort(function(a, b) { return a - b; });
    var median = times[Math.floor(times.length / 2)];
    var p95 = times[Math.floor(times.length * 0.95)];
    var minT = times[0];
    var maxT = times[times.length - 1];

    callbacks.printOutput("[Turbo Intruder] Timing statistics (" + N + " requests):");
    callbacks.printOutput("[Turbo Intruder]   Mean:   " + Math.round(mean) + "ms");
    callbacks.printOutput("[Turbo Intruder]   Median: " + median + "ms");
    callbacks.printOutput("[Turbo Intruder]   StdDev: " + Math.round(stddev) + "ms");
    callbacks.printOutput("[Turbo Intruder]   Min:    " + minT + "ms");
    callbacks.printOutput("[Turbo Intruder]   Max:    " + maxT + "ms");
    callbacks.printOutput("[Turbo Intruder]   P95:    " + p95 + "ms");

    if (stddev > mean * 0.5) {
        callbacks.printOutput("[Turbo Intruder] HIGH variance — server behavior is inconsistent. Good race condition target.");
    }
    callbacks.printOutput("[Turbo Intruder] === Timing analysis complete ===\n");
    return null;
});

callbacks.printOutput("[Turbo Intruder] v3 loaded — 5 attack types: high-speed, custom count, duplicate registration, double spend, timing analysis");
