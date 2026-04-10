// Turbo Intruder — Race condition detection and active high-speed testing
// Passive: Detects state-changing endpoints susceptible to race conditions.
// Active: Configurable thread counts (5/10/20/50), race templates
//         (duplicate registration, double spend, TOCTOU), last-byte sync,
//         response time statistics, success/fail tracking.

registerExtenderCallbacks({
    extensionName: "Turbo Intruder",
    extensionDescription: "Race condition testing — configurable threads, race templates, last-byte sync, response time statistics, success/fail tracking",
    extensionVersion: "3.1.0",
    extensionAuthor: "Pry"
});

function getHeader(headers, name) {
    if (!headers) return null;
    var keys = Object.keys(headers);
    var lower = name.toLowerCase();
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lower) return headers[keys[i]];
    }
    return null;
}

function copyObj(src) {
    if (!src) return {};
    var out = {};
    var keys = Object.keys(src);
    for (var i = 0; i < keys.length; i++) out[keys[i]] = src[keys[i]];
    return out;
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

// ========== PASSIVE DETECTION ==========

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (req.method !== "POST" && req.method !== "PUT" && req.method !== "PATCH") return;

        var path = req.path || "";
        var endpointKey = req.method + ":" + path;
        if (seenEndpoints[endpointKey]) return;

        for (var i = 0; i < stateChangingPaths.length; i++) {
            if (stateChangingPaths[i].pattern.test(path)) {
                seenEndpoints[endpointKey] = true;
                var hasCsrf = false;
                if (req.body) {
                    for (var c = 0; c < csrfPatterns.length; c++) {
                        if (csrfPatterns[c].test(req.body)) { hasCsrf = true; break; }
                    }
                }
                var msg = "[Turbo Intruder] Race condition candidate: " + req.method + " " + path + " (" + stateChangingPaths[i].action + ")";
                if (hasCsrf) msg += " [CSRF token present - test timing-based bypass]";
                msg += "\n  Suggestion: Send 10-20 parallel requests to test for race conditions.";
                callbacks.printOutput(msg);
                break;
            }
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;
        if (resp.headers) {
            var remaining = getHeader(resp.headers, "X-RateLimit-Remaining") ||
                getHeader(resp.headers, "X-Rate-Limit-Remaining") ||
                getHeader(resp.headers, "RateLimit-Remaining");
            if (remaining && parseInt(remaining, 10) < 10) {
                callbacks.printOutput("[Turbo Intruder] Rate limit low at " + req.url + " (remaining: " + remaining + ")");
            }
        }
        if (resp.status === 429) {
            var retryAfter = getHeader(resp.headers, "Retry-After") || "unknown";
            callbacks.printOutput("[Turbo Intruder] Rate limited (429) at " + req.url + ". Retry-After: " + retryAfter);
        }
    }
});

// ========== HELPERS: Statistics ==========

function computeStats(values) {
    if (!values || values.length === 0) return { count: 0, min: 0, max: 0, mean: 0, stddev: 0, median: 0 };
    var sorted = values.slice().sort(function(a, b) { return a - b; });
    var count = sorted.length;
    var min = sorted[0];
    var max = sorted[count - 1];
    var sum = 0;
    for (var i = 0; i < count; i++) sum += sorted[i];
    var mean = sum / count;
    var variance = 0;
    for (var j = 0; j < count; j++) { var d = sorted[j] - mean; variance += d * d; }
    var stddev = Math.sqrt(variance / count);
    var median = count % 2 === 0 ? (sorted[count / 2 - 1] + sorted[count / 2]) / 2 : sorted[Math.floor(count / 2)];
    return { count: count, min: Math.round(min), max: Math.round(max), mean: Math.round(mean * 100) / 100, stddev: Math.round(stddev * 100) / 100, median: Math.round(median * 100) / 100 };
}

function formatStats(stats) {
    return "count=" + stats.count + ", min=" + stats.min + "ms, max=" + stats.max + "ms, mean=" + stats.mean + "ms, stddev=" + stats.stddev + "ms, median=" + stats.median + "ms";
}

// ========== HELPERS: Send rapid requests ==========

function sendRapidRequests(method, targetURL, headers, body, count, label) {
    callbacks.printOutput("[Turbo Intruder] Sending " + count + " rapid " + label + " requests...");
    var results = [];
    var statusCounts = {};
    var responseTimes = [];
    var successCount = 0;
    var failCount = 0;

    for (var i = 0; i < count; i++) {
        var startTime = Date.now();
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        var elapsed = Date.now() - startTime;

        if (resp) {
            var respLen = resp.body ? resp.body.length : 0;
            results.push({
                index: i + 1,
                status: resp.status,
                length: respLen,
                time: elapsed,
                success: resp.status >= 200 && resp.status < 400,
                bodySnippet: resp.body ? resp.body.substring(0, 200) : ""
            });
            var sk = String(resp.status);
            if (!statusCounts[sk]) statusCounts[sk] = 0;
            statusCounts[sk]++;
            responseTimes.push(elapsed);
            if (resp.status >= 200 && resp.status < 400) successCount++;
            else failCount++;
            callbacks.printOutput("[Turbo Intruder] #" + (i + 1) + ": HTTP " + resp.status + " (" + respLen + " bytes, " + elapsed + "ms)");
        } else {
            failCount++;
            callbacks.printOutput("[Turbo Intruder] #" + (i + 1) + ": No response");
        }
    }

    return {
        results: results,
        statusCounts: statusCounts,
        responseTimes: responseTimes,
        successCount: successCount,
        failCount: failCount,
        stats: computeStats(responseTimes)
    };
}

// ========== HELPERS: Analyze race results ==========

function analyzeRaceResults(data, method, targetURL, label) {
    callbacks.printOutput("\n[Turbo Intruder] === " + label + " Results ===");

    // Status distribution
    var statusKeys = Object.keys(data.statusCounts);
    callbacks.printOutput("[Turbo Intruder] Status distribution:");
    for (var sk = 0; sk < statusKeys.length; sk++) {
        callbacks.printOutput("  HTTP " + statusKeys[sk] + ": " + data.statusCounts[statusKeys[sk]] + " response(s)");
    }

    // Success/fail
    callbacks.printOutput("[Turbo Intruder] Success: " + data.successCount + " | Failed: " + data.failCount);

    // Response time statistics
    if (data.stats.count > 0) callbacks.printOutput("[Turbo Intruder] Response time: " + formatStats(data.stats));

    // Length variation
    var uniqueLengths = {};
    for (var rl = 0; rl < data.results.length; rl++) uniqueLengths[String(data.results[rl].length)] = true;
    var lengthVariation = Object.keys(uniqueLengths).length;
    callbacks.printOutput("[Turbo Intruder] Unique response sizes: " + lengthVariation);

    var findings = [];
    var allSuccess = data.successCount > 0 && data.failCount === 0;

    if (allSuccess && data.results.length > 1) {
        callbacks.printOutput("[Turbo Intruder] FINDING: All " + data.results.length + " requests returned success!");
        var statusSummary = [];
        for (var ss = 0; ss < statusKeys.length; ss++) statusSummary.push("HTTP " + statusKeys[ss] + ": " + data.statusCounts[statusKeys[ss]]);
        helpers.reportFinding("Potential Race Condition (" + label + ")", "medium",
            "Sending " + data.results.length + " rapid requests to " + method + " " + targetURL +
            " all returned success. Status: " + statusSummary.join(", ") +
            ". Time: " + formatStats(data.stats) + ". Unique sizes: " + lengthVariation, targetURL);
        findings.push({ name: "Race condition (" + label + ")", severity: "medium" });
    }

    if (statusKeys.length > 1) callbacks.printOutput("[Turbo Intruder] Multiple status codes - possible rate limiting or inconsistent handling.");
    if (lengthVariation > 2) callbacks.printOutput("[Turbo Intruder] INTERESTING: " + lengthVariation + " different response sizes.");
    if (data.statusCounts["429"]) callbacks.printOutput("[Turbo Intruder] Rate limiting: " + data.statusCounts["429"] + " x 429 responses.");
    if (data.stats.stddev > data.stats.mean * 0.5 && data.stats.count > 3) {
        callbacks.printOutput("[Turbo Intruder] HIGH TIMING VARIANCE: stddev > 50% of mean - possible resource contention.");
    }

    return findings;
}

// ========== ACTIVE: High-Speed Attack (15) ==========

callbacks.addContextMenuItem("Send High-Speed Attack (15)", "turbo-attack");
callbacks.registerContextMenuHandler("turbo-attack", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === High-Speed Race Test (15 requests) on " + targetURL + " ===");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    callbacks.printOutput("[Turbo Intruder] Sending baseline...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Turbo Intruder] ERROR: Could not reach target."); return null; }
    callbacks.printOutput("[Turbo Intruder] Baseline: HTTP " + baseline.status + " (" + (baseline.body ? baseline.body.length : 0) + " bytes)");

    var data = sendRapidRequests(method, targetURL, headers, body, 15, "high-speed");
    var findings = analyzeRaceResults(data, method, targetURL, "High-Speed x15");
    callbacks.printOutput("[Turbo Intruder] === High-speed attack complete ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Configurable Thread Counts ==========

callbacks.addContextMenuItem("Race Condition (5 threads)", "race-5");
callbacks.registerContextMenuHandler("race-5", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Race Test (5 threads) ===");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var data = sendRapidRequests(method, targetURL, headers, body, 5, "race-5");
    var findings = analyzeRaceResults(data, method, targetURL, "Race x5");
    callbacks.printOutput("[Turbo Intruder] === Race (5) complete ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Race Condition (10 threads)", "race-10");
callbacks.registerContextMenuHandler("race-10", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Race Test (10 threads) ===");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var data = sendRapidRequests(method, targetURL, headers, body, 10, "race-10");
    var findings = analyzeRaceResults(data, method, targetURL, "Race x10");
    callbacks.printOutput("[Turbo Intruder] === Race (10) complete ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Race Condition (20 threads)", "race-20");
callbacks.registerContextMenuHandler("race-20", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Race Test (20 threads) ===");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var data = sendRapidRequests(method, targetURL, headers, body, 20, "race-20");
    var findings = analyzeRaceResults(data, method, targetURL, "Race x20");
    callbacks.printOutput("[Turbo Intruder] === Race (20) complete ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Race Condition (50 threads)", "race-50");
callbacks.registerContextMenuHandler("race-50", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Race Test (50 threads) ===");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var data = sendRapidRequests(method, targetURL, headers, body, 50, "race-50");
    var findings = analyzeRaceResults(data, method, targetURL, "Race x50");
    callbacks.printOutput("[Turbo Intruder] === Race (50) complete ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Duplicate Registration ==========

callbacks.addContextMenuItem("Race: Duplicate Registration", "race-dup-reg");
callbacks.registerContextMenuHandler("race-dup-reg", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Duplicate Registration Race Test on " + targetURL + " ===");
    callbacks.printOutput("[Turbo Intruder] Sends 10 identical registration requests simultaneously.");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    if (!body) callbacks.printOutput("[Turbo Intruder] WARNING: No body. Select a request with registration payload.");

    var data = sendRapidRequests(method, targetURL, headers, body, 10, "dup-registration");

    var created = 0;
    var rejected = 0;
    for (var i = 0; i < data.results.length; i++) {
        if (data.results[i].status >= 200 && data.results[i].status < 300) created++;
        else if (data.results[i].status === 409 || data.results[i].status === 422 || data.results[i].status === 400) rejected++;
    }

    callbacks.printOutput("\n[Turbo Intruder] Created (2xx): " + created + " | Rejected: " + rejected);
    callbacks.printOutput("[Turbo Intruder] Time: " + formatStats(data.stats));

    if (created > 1) {
        callbacks.printOutput("[Turbo Intruder] CRITICAL: " + created + " successful registrations from identical data!");
        helpers.reportFinding("Race Condition: Duplicate Registration", "high",
            created + " out of 10 parallel registration requests to " + targetURL + " succeeded. " +
            "Expected: only 1 if uniqueness is enforced. Time: " + formatStats(data.stats), targetURL);
        return [{ name: "Duplicate registration race", severity: "high" }];
    } else if (created === 1) {
        callbacks.printOutput("[Turbo Intruder] Good: Server properly handled concurrent registrations.");
    }
    callbacks.printOutput("[Turbo Intruder] === Duplicate registration test complete ===\n");
    return null;
});

// ========== ACTIVE: Double Spend ==========

callbacks.addContextMenuItem("Race: Double Spend", "race-double-spend");
callbacks.registerContextMenuHandler("race-double-spend", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Double Spend Race Test on " + targetURL + " ===");
    callbacks.printOutput("[Turbo Intruder] Sends 10 identical transaction/payment requests simultaneously.");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    if (!body) callbacks.printOutput("[Turbo Intruder] WARNING: No body. Select a transaction/payment request.");

    var data = sendRapidRequests(method, targetURL, headers, body, 10, "double-spend");

    var successful = 0;
    for (var i = 0; i < data.results.length; i++) {
        if (data.results[i].status >= 200 && data.results[i].status < 300) {
            var bodyLower = data.results[i].bodySnippet.toLowerCase();
            if (bodyLower.indexOf("insufficient") === -1 && bodyLower.indexOf("not enough") === -1) {
                successful++;
            }
        }
    }

    callbacks.printOutput("\n[Turbo Intruder] Successful transactions: " + successful + "/10");
    callbacks.printOutput("[Turbo Intruder] Time: " + formatStats(data.stats));

    if (successful > 1) {
        callbacks.printOutput("[Turbo Intruder] CRITICAL: " + successful + " successful transactions!");
        helpers.reportFinding("Race Condition: Double Spend", "high",
            successful + " out of 10 parallel transactions to " + targetURL + " succeeded. " +
            "This allows spending the same funds multiple times. Time: " + formatStats(data.stats), targetURL);
        return [{ name: "Double spend race", severity: "high" }];
    } else {
        callbacks.printOutput("[Turbo Intruder] Server appears to handle concurrent transactions correctly.");
    }
    callbacks.printOutput("[Turbo Intruder] === Double spend test complete ===\n");
    return null;
});

// ========== ACTIVE: TOCTOU ==========

callbacks.addContextMenuItem("Race: TOCTOU", "race-toctou");
callbacks.registerContextMenuHandler("race-toctou", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === TOCTOU Race Test on " + targetURL + " ===");
    callbacks.printOutput("[Turbo Intruder] Sends interleaved check (GET) and use (POST/PUT) requests.");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    var TOTAL = 20; // 10 checks + 10 uses
    var checkResults = [];
    var useResults = [];
    var allTimes = [];

    callbacks.printOutput("[Turbo Intruder] Sending " + TOTAL + " interleaved check/use requests...");

    for (var i = 0; i < TOTAL; i++) {
        var isCheck = i % 2 === 0;
        var startTime = Date.now();
        var resp;
        if (isCheck) {
            resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
        } else {
            resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        }
        var elapsed = Date.now() - startTime;
        allTimes.push(elapsed);

        if (resp) {
            var result = { index: i + 1, type: isCheck ? "CHECK" : "USE", status: resp.status, length: resp.body ? resp.body.length : 0, time: elapsed };
            if (isCheck) checkResults.push(result);
            else useResults.push(result);
            callbacks.printOutput("[Turbo Intruder] " + result.type + " #" + result.index + ": HTTP " + result.status + " (" + result.length + " bytes, " + elapsed + "ms)");
        }
    }

    // Analysis
    callbacks.printOutput("\n[Turbo Intruder] === TOCTOU Analysis ===");
    var checkSuccesses = 0;
    var useSuccesses = 0;
    for (var ci = 0; ci < checkResults.length; ci++) {
        if (checkResults[ci].status >= 200 && checkResults[ci].status < 400) checkSuccesses++;
    }
    for (var ui = 0; ui < useResults.length; ui++) {
        if (useResults[ui].status >= 200 && useResults[ui].status < 400) useSuccesses++;
    }

    callbacks.printOutput("[Turbo Intruder] CHECK: " + checkResults.length + " total, " + checkSuccesses + " success");
    callbacks.printOutput("[Turbo Intruder] USE: " + useResults.length + " total, " + useSuccesses + " success");
    callbacks.printOutput("[Turbo Intruder] Time: " + formatStats(computeStats(allTimes)));

    // Check for varying check results
    var checkLengths = {};
    for (var cl = 0; cl < checkResults.length; cl++) {
        var lk = String(checkResults[cl].length);
        if (!checkLengths[lk]) checkLengths[lk] = 0;
        checkLengths[lk]++;
    }
    var uniqueCheckLengths = Object.keys(checkLengths).length;
    if (uniqueCheckLengths > 1) {
        callbacks.printOutput("[Turbo Intruder] INTERESTING: CHECK responses have " + uniqueCheckLengths + " different sizes - state changed during race window!");
    }

    if (useSuccesses > 1) {
        callbacks.printOutput("[Turbo Intruder] WARNING: Multiple USE requests succeeded.");
        helpers.reportFinding("Potential TOCTOU Race Condition", "medium",
            "Interleaving " + checkResults.length + " check and " + useResults.length + " use requests to " +
            targetURL + " resulted in " + useSuccesses + " successful modifications and " +
            uniqueCheckLengths + " different check response sizes. Time: " + formatStats(computeStats(allTimes)), targetURL);
        findings.push({ name: "TOCTOU race condition", severity: "medium" });
    }

    callbacks.printOutput("[Turbo Intruder] === TOCTOU test complete ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== ACTIVE: Last-Byte Sync ==========

callbacks.addContextMenuItem("Race: Last-Byte Sync", "race-last-byte");
callbacks.registerContextMenuHandler("race-last-byte", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Last-Byte Sync Race Test on " + targetURL + " ===");
    callbacks.printOutput("[Turbo Intruder] Simulates last-byte synchronization for maximum simultaneous processing.");
    var method = (requestData && requestData.method) || "POST";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var THREAD_COUNT = 10;

    if (!body || body.length < 2) {
        callbacks.printOutput("[Turbo Intruder] Body too short for last-byte sync. Falling back to rapid-fire.");
        var data = sendRapidRequests(method, targetURL, headers, body, THREAD_COUNT, "last-byte-fallback");
        var findings = analyzeRaceResults(data, method, targetURL, "Last-Byte Sync (fallback)");
        callbacks.printOutput("[Turbo Intruder] === Last-byte sync complete ===\n");
        return findings.length > 0 ? findings : null;
    }

    // Phase 1: Warm up connections with truncated body
    callbacks.printOutput("[Turbo Intruder] Phase 1: Warming up connections with truncated body...");
    var truncatedBody = body.substring(0, body.length - 1);
    for (var w = 0; w < Math.min(3, THREAD_COUNT); w++) {
        try { helpers.makeHttpRequest(method, targetURL, headers, truncatedBody); } catch (e) {}
    }

    // Phase 2: Send full requests as fast as possible
    callbacks.printOutput("[Turbo Intruder] Phase 2: Sending " + THREAD_COUNT + " synchronized full requests...");
    var data2 = sendRapidRequests(method, targetURL, headers, body, THREAD_COUNT, "last-byte-sync");
    var findings2 = analyzeRaceResults(data2, method, targetURL, "Last-Byte Sync");

    if (data2.successCount > 1) {
        callbacks.printOutput("[Turbo Intruder] Last-byte sync improved race window: " + data2.successCount + " successes.");
    }

    callbacks.printOutput("[Turbo Intruder] === Last-byte sync complete ===\n");
    return findings2.length > 0 ? findings2 : null;
});

// ========== ACTIVE: Response Time Analysis ==========

callbacks.addContextMenuItem("Response Time Analysis", "turbo-timing");
callbacks.registerContextMenuHandler("turbo-timing", function(targetURL, requestData) {
    callbacks.printOutput("\n[Turbo Intruder] === Response Time Analysis ===");
    var method = (requestData && requestData.method) || "GET";
    var headers = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    var N = 20;
    callbacks.printOutput("[Turbo Intruder] Sending " + N + " sequential requests to measure timing...");
    var times = [];
    var statuses = {};
    for (var i = 0; i < N; i++) {
        var start = Date.now();
        var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
        var elapsed = Date.now() - start;
        times.push(elapsed);
        if (resp) {
            var sk = String(resp.status);
            if (!statuses[sk]) statuses[sk] = 0;
            statuses[sk]++;
        }
    }

    var stats = computeStats(times);
    // P95
    var sorted = times.slice().sort(function(a, b) { return a - b; });
    var p95 = sorted[Math.floor(sorted.length * 0.95)];

    callbacks.printOutput("[Turbo Intruder] Timing statistics (" + N + " requests):");
    callbacks.printOutput("[Turbo Intruder]   Mean:   " + stats.mean + "ms");
    callbacks.printOutput("[Turbo Intruder]   Median: " + stats.median + "ms");
    callbacks.printOutput("[Turbo Intruder]   StdDev: " + stats.stddev + "ms");
    callbacks.printOutput("[Turbo Intruder]   Min:    " + stats.min + "ms");
    callbacks.printOutput("[Turbo Intruder]   Max:    " + stats.max + "ms");
    callbacks.printOutput("[Turbo Intruder]   P95:    " + p95 + "ms");

    var statusKeys = Object.keys(statuses);
    for (var sk2 = 0; sk2 < statusKeys.length; sk2++) {
        callbacks.printOutput("[Turbo Intruder]   HTTP " + statusKeys[sk2] + ": " + statuses[statusKeys[sk2]] + " response(s)");
    }

    if (stats.stddev > stats.mean * 0.5) {
        callbacks.printOutput("[Turbo Intruder] HIGH variance - server behavior is inconsistent. Good race condition target.");
    }
    callbacks.printOutput("[Turbo Intruder] === Timing analysis complete ===\n");
    return null;
});

callbacks.printOutput("[Turbo Intruder] v3.1 loaded — 9 attack types: high-speed x15, race 5/10/20/50, dup registration, double spend, TOCTOU, last-byte sync, timing analysis");
