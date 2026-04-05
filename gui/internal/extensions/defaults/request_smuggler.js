// Request Smuggler — HTTP request smuggling detection + active probing
// Passive: Detects TE/CL conflicts, obfuscated TE headers, HTTP/2 downgrade.
// Active: Sends CL.TE and TE.CL timing probes to detect desync.

registerExtenderCallbacks({
    extensionName: "Request Smuggler",
    extensionDescription: "Detects HTTP request smuggling indicators and actively probes for CL.TE and TE.CL desync",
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

function getAllHeaderVariants(headers, name) {
    var results = [];
    if (!headers) return results;
    var keys = Object.keys(headers);
    var lower = name.toLowerCase();
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lower) {
            results.push({ key: keys[i], value: headers[keys[i]] });
        }
    }
    return results;
}

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

// ========== PASSIVE DETECTION ==========

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        var reqHeaders = req.headers || {};
        var respHeaders = (resp && resp.headers) ? resp.headers : {};

        var reqTE = getHeader(reqHeaders, "Transfer-Encoding");
        var reqCL = getHeader(reqHeaders, "Content-Length");
        var respTE = getHeader(respHeaders, "Transfer-Encoding");
        var respCL = getHeader(respHeaders, "Content-Length");

        // TE + CL conflict in request
        if (reqTE && reqCL) {
            issues.push({
                name: "HTTP Request Smuggling: TE+CL Conflict in Request",
                detail: "Request to " + url + " contains both Transfer-Encoding (" + reqTE + ") and " +
                    "Content-Length (" + reqCL + ") headers. This is the primary indicator of request smuggling " +
                    "vulnerability. Front-end and back-end servers may parse the request differently.",
                severity: "high",
                confidence: "firm",
                remediation: "Ensure the server normalizes requests to use only one of TE or CL. Reject ambiguous requests.",
                url: url
            });
        }

        // TE + CL conflict in response
        if (respTE && respCL) {
            issues.push({
                name: "HTTP Request Smuggling: TE+CL Conflict in Response",
                detail: "Response from " + url + " contains both Transfer-Encoding (" + respTE + ") and " +
                    "Content-Length (" + respCL + ") headers. This may indicate the server is vulnerable to " +
                    "response smuggling or desync attacks.",
                severity: "high",
                confidence: "firm",
                remediation: "Configure the server to use only one message framing mechanism per response.",
                url: url
            });
        }

        // Check for obfuscated Transfer-Encoding values
        if (reqTE) {
            var teValue = reqTE.toLowerCase();
            var obfuscated = false;
            if (teValue.indexOf("chunked") !== -1 && teValue !== "chunked") {
                obfuscated = true;
            }
            if (teValue.indexOf("\t") !== -1 || teValue.indexOf(" chunked") !== -1) {
                obfuscated = true;
            }
            if (teValue.indexOf(",") !== -1) {
                obfuscated = true;
            }

            if (obfuscated) {
                issues.push({
                    name: "HTTP Request Smuggling: Obfuscated Transfer-Encoding",
                    detail: "Request to " + url + " contains an obfuscated Transfer-Encoding header: '" + reqTE + "'. " +
                        "Different servers may interpret this differently, enabling TE.TE desync attacks.",
                    severity: "high",
                    confidence: "firm",
                    remediation: "Normalize Transfer-Encoding headers. Reject requests with non-standard TE values.",
                    url: url
                });
            }
        }

        // Check for HTTP/2 downgrade indicators
        if (resp && resp.headers) {
            var via = getHeader(respHeaders, "Via");
            if (via) {
                var hasH2 = via.indexOf("2") !== -1 || via.indexOf("h2") !== -1;
                var hasHTTP11 = via.indexOf("1.1") !== -1;

                if (hasH2 && hasHTTP11) {
                    issues.push({
                        name: "HTTP/2 Downgrade Detected",
                        detail: "Response from " + url + " has Via header indicating HTTP/2 to HTTP/1.1 downgrade: " + via + ". " +
                            "HTTP/2 downgrading can enable H2.CL and H2.TE desync attacks when the front-end uses HTTP/2 " +
                            "but the back-end uses HTTP/1.1.",
                        severity: "high",
                        confidence: "tentative",
                        remediation: "Use end-to-end HTTP/2. If downgrading is necessary, ensure proper request normalization.",
                        url: url
                    });
                }
            }
        }

        // Check for smuggled request indicators in response body
        if (resp && resp.body) {
            var smuggleIndicators = [
                { pattern: /HTTP\/1\.[01]\s+\d{3}/g, name: "HTTP response line in body" },
                { pattern: /0\r\n\r\n/g, name: "Chunked terminator in body" }
            ];

            for (var si = 0; si < smuggleIndicators.length; si++) {
                smuggleIndicators[si].pattern.lastIndex = 0;
                if (smuggleIndicators[si].pattern.test(resp.body)) {
                    issues.push({
                        name: "Potential Request Smuggling Evidence: " + smuggleIndicators[si].name,
                        detail: "Response body from " + url + " contains " + smuggleIndicators[si].name + ". " +
                            "This may indicate successful request smuggling where a second response is embedded in the body.",
                        severity: "high",
                        confidence: "tentative",
                        remediation: "Investigate for request smuggling. Test with CL.TE and TE.CL payloads.",
                        url: url
                    });
                }
            }
        }

        // Check for proxy/server headers that indicate multi-tier architecture
        if (resp && resp.headers) {
            var proxyIndicators = [];
            if (getHeader(respHeaders, "Via")) proxyIndicators.push("Via");
            if (getHeader(respHeaders, "X-Forwarded-For")) proxyIndicators.push("X-Forwarded-For");
            if (getHeader(respHeaders, "X-Forwarded-Host")) proxyIndicators.push("X-Forwarded-Host");
            if (getHeader(respHeaders, "X-Cache")) proxyIndicators.push("X-Cache");
            if (getHeader(respHeaders, "CF-RAY")) proxyIndicators.push("CF-RAY (Cloudflare)");
            if (getHeader(respHeaders, "X-Amz-Cf-Id")) proxyIndicators.push("X-Amz-Cf-Id (CloudFront)");

            if (proxyIndicators.length >= 2) {
                issues.push({
                    name: "Multi-Tier Architecture Detected (Smuggling Target)",
                    detail: "Response from " + url + " shows proxy indicators: " + proxyIndicators.join(", ") + ". " +
                        "Multi-tier architectures (CDN/load balancer + origin) are the primary target for request smuggling attacks.",
                    severity: "info",
                    confidence: "certain",
                    remediation: "Ensure all tiers handle TE/CL headers consistently. Consider using HTTP/2 end-to-end.",
                    url: url
                });
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Request Smuggler] Found " + issues.length + " smuggling indicator(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test HTTP Request Smuggling", "test-smuggling");
callbacks.registerContextMenuHandler("test-smuggling", function(targetURL, requestData) {
    callbacks.printOutput("\n[Request Smuggler] === Testing HTTP Request Smuggling on " + targetURL + " ===");
    callbacks.printOutput("[Request Smuggler] NOTE: These are safe informational probes. They detect desync potential via timing and response analysis.");

    var host = getHost(targetURL);
    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var findings = [];

    // Step 1: Baseline timing
    callbacks.printOutput("[Request Smuggler] Fetching baseline response...");
    var baselineStart = Date.now();
    var baseline = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    var baselineTime = Date.now() - baselineStart;
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Request Smuggler] ERROR: Could not reach target.");
        return null;
    }
    callbacks.printOutput("[Request Smuggler] Baseline: HTTP " + baseline.status + " in " + baselineTime + "ms");

    // Step 2: Check for multi-tier architecture
    var hasProxy = false;
    var proxyEvidence = [];
    if (baseline.headers) {
        var proxyHdrs = ["Via", "X-Cache", "X-Forwarded-For", "CF-RAY", "X-Amz-Cf-Id", "X-Served-By", "X-Varnish"];
        for (var ph = 0; ph < proxyHdrs.length; ph++) {
            var pv = getHeader(baseline.headers, proxyHdrs[ph]);
            if (pv) {
                hasProxy = true;
                proxyEvidence.push(proxyHdrs[ph] + ": " + pv);
            }
        }
    }
    if (hasProxy) {
        callbacks.printOutput("[Request Smuggler] Multi-tier architecture detected: " + proxyEvidence.join(", "));
    } else {
        callbacks.printOutput("[Request Smuggler] No obvious proxy/CDN headers detected. Smuggling may still be possible.");
    }

    // Step 3: CL.TE detection probe
    // Send a request with Content-Length that is shorter than the body,
    // combined with Transfer-Encoding: chunked.
    // If the front-end uses CL and the back-end uses TE, the back-end will wait for the
    // chunked terminator and eventually time out, revealing a CL.TE desync.
    callbacks.printOutput("[Request Smuggler] Testing CL.TE desync probe...");
    var clteHeaders = {};
    var hKeys = Object.keys(originalHeaders);
    for (var k = 0; k < hKeys.length; k++) {
        clteHeaders[hKeys[k]] = originalHeaders[hKeys[k]];
    }
    clteHeaders["Content-Type"] = "application/x-www-form-urlencoded";
    clteHeaders["Content-Length"] = "4";
    clteHeaders["Transfer-Encoding"] = "chunked";

    // The body: CL says 4 bytes ("1\r\nZ"), TE says chunk "1\r\nZ\r\n" then expects "0\r\n\r\n"
    // If backend uses TE, it reads "1\r\nZ\r\n" as a 1-byte chunk, then waits for next chunk => timeout
    var clteBody = "1\r\nZ\r\nQ";

    var clteStart = Date.now();
    var clteResp = helpers.makeHttpRequest("POST", targetURL, clteHeaders, clteBody);
    var clteTime = Date.now() - clteStart;

    if (clteResp) {
        callbacks.printOutput("[Request Smuggler] CL.TE probe: HTTP " + clteResp.status + " in " + clteTime + "ms");

        // If the response took significantly longer (>5s more than baseline), it may indicate
        // the back-end waited for more chunked data
        if (clteTime > baselineTime + 5000) {
            callbacks.printOutput("[Request Smuggler] FINDING: CL.TE desync detected! Response was " + (clteTime - baselineTime) + "ms slower than baseline.");
            helpers.reportFinding(
                "HTTP Request Smuggling: CL.TE Desync Detected",
                "high",
                "A CL.TE desync was detected at " + targetURL + ". The probe request with conflicting " +
                "Content-Length and Transfer-Encoding headers caused a " + clteTime + "ms response time " +
                "(baseline: " + baselineTime + "ms), indicating the back-end parsed Transfer-Encoding while " +
                "the front-end parsed Content-Length.\n" +
                "Proxy evidence: " + (proxyEvidence.length > 0 ? proxyEvidence.join(", ") : "none detected"),
                targetURL
            );
            findings.push({ name: "CL.TE desync", severity: "high", url: targetURL });
        }

        // Also check for anomalous status codes
        if (clteResp.status === 400 || clteResp.status === 501) {
            callbacks.printOutput("[Request Smuggler] Note: Server returned " + clteResp.status + " which may indicate TE/CL conflict handling.");
        }
    }

    // Step 4: TE.CL detection probe
    // Send a request where TE says the body is complete (0\r\n\r\n terminator) but CL is larger.
    // If front-end uses TE and back-end uses CL, the back-end will wait for more data => timeout.
    callbacks.printOutput("[Request Smuggler] Testing TE.CL desync probe...");
    var teclHeaders = {};
    for (var k2 = 0; k2 < hKeys.length; k2++) {
        teclHeaders[hKeys[k2]] = originalHeaders[hKeys[k2]];
    }
    teclHeaders["Content-Type"] = "application/x-www-form-urlencoded";
    teclHeaders["Content-Length"] = "100";
    teclHeaders["Transfer-Encoding"] = "chunked";

    // TE sees "0\r\n\r\n" = end of chunks. CL says 100 bytes, so backend waits for 95 more bytes.
    var teclBody = "0\r\n\r\n";

    var teclStart = Date.now();
    var teclResp = helpers.makeHttpRequest("POST", targetURL, teclHeaders, teclBody);
    var teclTime = Date.now() - teclStart;

    if (teclResp) {
        callbacks.printOutput("[Request Smuggler] TE.CL probe: HTTP " + teclResp.status + " in " + teclTime + "ms");

        if (teclTime > baselineTime + 5000) {
            callbacks.printOutput("[Request Smuggler] FINDING: TE.CL desync detected! Response was " + (teclTime - baselineTime) + "ms slower than baseline.");
            helpers.reportFinding(
                "HTTP Request Smuggling: TE.CL Desync Detected",
                "high",
                "A TE.CL desync was detected at " + targetURL + ". The probe request caused a " +
                teclTime + "ms response time (baseline: " + baselineTime + "ms), indicating the front-end " +
                "parsed Transfer-Encoding while the back-end parsed Content-Length.\n" +
                "Proxy evidence: " + (proxyEvidence.length > 0 ? proxyEvidence.join(", ") : "none detected"),
                targetURL
            );
            findings.push({ name: "TE.CL desync", severity: "high", url: targetURL });
        }
    }

    // Step 5: TE.TE obfuscation test
    callbacks.printOutput("[Request Smuggler] Testing TE.TE obfuscation variants...");
    var teObfuscations = [
        { te: "chunked", desc: "Standard chunked" },
        { te: " chunked", desc: "Leading space" },
        { te: "chunked, cow", desc: "Extra value after chunked" },
        { te: "cow, chunked", desc: "Extra value before chunked" },
        { te: "\tchunked", desc: "Tab prefix" },
        { te: "Chunked", desc: "Capitalized" }
    ];

    for (var te = 0; te < teObfuscations.length; te++) {
        var teVariant = teObfuscations[te];
        var teHeaders = {};
        for (var k3 = 0; k3 < hKeys.length; k3++) {
            teHeaders[hKeys[k3]] = originalHeaders[hKeys[k3]];
        }
        teHeaders["Content-Type"] = "application/x-www-form-urlencoded";
        teHeaders["Transfer-Encoding"] = teVariant.te;
        teHeaders["Content-Length"] = "5";

        var teResp = helpers.makeHttpRequest("POST", targetURL, teHeaders, "0\r\n\r\n");
        if (teResp) {
            if (teResp.status !== baseline.status && teResp.status !== 400 && teResp.status !== 501) {
                callbacks.printOutput("[Request Smuggler] TE obfuscation '" + teVariant.desc + "' caused different response: HTTP " + teResp.status);
                findings.push({ name: "TE obfuscation: " + teVariant.desc, severity: "medium", url: targetURL });
            }
        }
    }

    if (findings.length > 0) {
        callbacks.printOutput("[Request Smuggler] RESULTS: " + findings.length + " potential smuggling vector(s) found.");
    } else {
        callbacks.printOutput("[Request Smuggler] No smuggling vectors detected. Server appears to handle TE/CL consistently.");
    }

    callbacks.printOutput("[Request Smuggler] === Smuggling test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[Request Smuggler] Extension loaded — passive smuggling detection + active CL.TE/TE.CL/TE.TE probing");
