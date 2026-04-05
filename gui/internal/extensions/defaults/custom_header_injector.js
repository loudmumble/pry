// Custom Header Injector — Active security header injection testing
// Passive: Logs injected test headers and detects reflection.
// Active: Sends requests with common security-bypass headers, compares responses.

registerExtenderCallbacks({
    extensionName: "Custom Header Injector",
    extensionDescription: "Actively injects security-bypass headers (X-Forwarded-For, X-Original-URL, etc.) and detects response differences",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var bypassHeaders = [
    { name: "X-Forwarded-For", value: "127.0.0.1", desc: "IP spoofing — bypass IP-based restrictions" },
    { name: "X-Real-IP", value: "127.0.0.1", desc: "IP spoofing — bypass IP-based restrictions" },
    { name: "X-Originating-IP", value: "127.0.0.1", desc: "IP spoofing — bypass IP-based restrictions" },
    { name: "True-Client-IP", value: "127.0.0.1", desc: "Akamai IP spoofing" },
    { name: "X-Client-IP", value: "127.0.0.1", desc: "IP spoofing — bypass IP-based restrictions" },
    { name: "CF-Connecting-IP", value: "127.0.0.1", desc: "Cloudflare IP spoofing" },
    { name: "X-Custom-IP-Authorization", value: "127.0.0.1", desc: "Custom IP authorization bypass" },
    { name: "X-Forwarded-Host", value: "localhost", desc: "Host header injection" },
    { name: "X-Original-URL", value: "/admin", desc: "URL rewrite bypass (Nginx/IIS)" },
    { name: "X-Rewrite-URL", value: "/admin", desc: "URL rewrite bypass" },
    { name: "X-Forwarded-Proto", value: "https", desc: "Protocol spoofing" },
    { name: "X-Forwarded-Port", value: "443", desc: "Port spoofing" },
    { name: "X-Host", value: "localhost", desc: "Host header injection variant" },
    { name: "X-HTTP-Method-Override", value: "PUT", desc: "Method override — bypass method restrictions" },
    { name: "X-Method-Override", value: "PUT", desc: "Method override variant" }
];

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Inject Custom Headers", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[Header Injector] === Injecting Custom Security Headers on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Send baseline
    callbacks.printOutput("[Header Injector] Sending baseline request...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Header Injector] Result: Could not reach target.");
        return null;
    }

    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Header Injector] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    var findings = 0;

    for (var i = 0; i < bypassHeaders.length; i++) {
        var bh = bypassHeaders[i];

        // Clone headers and add the test header
        var testHeaders = {};
        var hKeys = Object.keys(headers);
        for (var hk = 0; hk < hKeys.length; hk++) {
            testHeaders[hKeys[hk]] = headers[hKeys[hk]];
        }
        testHeaders[bh.name] = bh.value;

        callbacks.printOutput("[Header Injector] Testing: " + bh.name + ": " + bh.value + " (" + bh.desc + ")");
        var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, body);

        if (!resp || !resp.status) {
            callbacks.printOutput("[Header Injector]   No response");
            continue;
        }

        var respLen = resp.body ? resp.body.length : 0;
        var statusDiff = resp.status !== baseline.status;
        var sizeDiff = Math.abs(respLen - baselineLen) > 100;
        var wasBlocked = baseline.status === 403 || baseline.status === 401;
        var nowAllowed = resp.status >= 200 && resp.status < 400;

        // Check for reflection in response
        var reflected = resp.body && resp.body.indexOf(bh.value) !== -1;

        if (wasBlocked && nowAllowed) {
            callbacks.printOutput("[Header Injector] FINDING: Access BYPASS! " + bh.name + " changed " + baseline.status + " -> " + resp.status);
            helpers.reportFinding(
                "Access Control Bypass via " + bh.name,
                "high",
                "Adding '" + bh.name + ": " + bh.value + "' to the request changed the response from HTTP " +
                baseline.status + " to HTTP " + resp.status + " at " + targetURL + ". " +
                "The server may trust this header for access control decisions. " + bh.desc,
                targetURL
            );
            findings++;
        } else if (statusDiff) {
            callbacks.printOutput("[Header Injector] INTERESTING: Status changed " + baseline.status + " -> " + resp.status + " with " + bh.name);
            helpers.reportFinding(
                "Response Change with " + bh.name,
                "medium",
                "Adding '" + bh.name + ": " + bh.value + "' changed the response status from " +
                baseline.status + " to " + resp.status + " at " + targetURL + ". Investigate further.",
                targetURL
            );
            findings++;
        } else if (reflected) {
            callbacks.printOutput("[Header Injector] FINDING: Header value reflected in response body!");
            helpers.reportFinding(
                "Header Reflection: " + bh.name,
                "medium",
                "The value of '" + bh.name + ": " + bh.value + "' is reflected in the response body at " +
                targetURL + ". This may enable header injection or SSRF attacks.",
                targetURL
            );
            findings++;
        } else if (sizeDiff) {
            callbacks.printOutput("[Header Injector]   HTTP " + resp.status + " (" + respLen + " bytes) — different body size (diff: " + Math.abs(respLen - baselineLen) + ")");
        } else {
            callbacks.printOutput("[Header Injector]   HTTP " + resp.status + " (" + respLen + " bytes) — no change");
        }
    }

    // Test X-Original-URL and X-Rewrite-URL with the actual target path
    var pathMatch = /^https?:\/\/[^\/]+(\/[^?#]*)/.exec(targetURL);
    if (pathMatch && (baseline.status === 403 || baseline.status === 401)) {
        var targetPath = pathMatch[1];
        var baseUrl = targetURL.substring(0, targetURL.indexOf(targetPath));

        var urlOverrideHeaders = ["X-Original-URL", "X-Rewrite-URL"];
        for (var u = 0; u < urlOverrideHeaders.length; u++) {
            var overrideHeaders = {};
            var ohKeys = Object.keys(headers);
            for (var ok = 0; ok < ohKeys.length; ok++) {
                overrideHeaders[ohKeys[ok]] = headers[ohKeys[ok]];
            }
            overrideHeaders[urlOverrideHeaders[u]] = targetPath;

            callbacks.printOutput("[Header Injector] Testing URL override: GET / with " + urlOverrideHeaders[u] + ": " + targetPath);
            var overrideResp = helpers.makeHttpRequest("GET", baseUrl + "/", overrideHeaders, "");
            if (overrideResp && overrideResp.status >= 200 && overrideResp.status < 400) {
                callbacks.printOutput("[Header Injector] FINDING: URL override bypass with " + urlOverrideHeaders[u] + "!");
                helpers.reportFinding(
                    "Access Control Bypass via " + urlOverrideHeaders[u],
                    "high",
                    "Sending GET / with '" + urlOverrideHeaders[u] + ": " + targetPath + "' to " +
                    baseUrl + " returned HTTP " + overrideResp.status + " (original path returned " +
                    baseline.status + "). The server processes URL override headers, bypassing path-based access controls.",
                    targetURL
                );
                findings++;
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[Header Injector] Result: No header-based bypasses detected.");
    } else {
        callbacks.printOutput("[Header Injector] Result: " + findings + " finding(s) from header injection.");
    }
    callbacks.printOutput("[Header Injector] === Header injection test complete ===\n");
    return null;
});

callbacks.printOutput("[Custom Header Injector] Extension loaded — " + bypassHeaders.length + " security-bypass headers ready");
