// Param Miner — Hidden parameter discovery
// Tests for common hidden headers, query parameters, and cache key headers.

registerExtenderCallbacks({
    extensionName: "Param Miner",
    extensionDescription: "Discovers hidden parameters by detecting common hidden headers, query parameters, and cache key manipulation opportunities",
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

var hiddenHeaders = [
    { name: "X-Forwarded-Host", desc: "Can override the Host header, potentially leading to cache poisoning or SSRF" },
    { name: "X-Original-URL", desc: "IIS/Nginx URL rewrite bypass — can access restricted paths" },
    { name: "X-Rewrite-URL", desc: "URL rewrite override — can bypass access controls" },
    { name: "X-Forwarded-Scheme", desc: "Can force HTTP/HTTPS redirect loops or protocol-level attacks" },
    { name: "X-Forwarded-Proto", desc: "Protocol override — can cause redirect loops or mixed content" },
    { name: "X-Forwarded-Port", desc: "Port override — can affect routing decisions" },
    { name: "X-Host", desc: "Alternative Host header — may be processed by backend" },
    { name: "X-Custom-IP-Authorization", desc: "IP-based access control bypass" },
    { name: "X-Originating-IP", desc: "IP spoofing for access control bypass" },
    { name: "X-Remote-IP", desc: "IP spoofing for access control bypass" },
    { name: "X-Client-IP", desc: "IP spoofing for access control bypass" },
    { name: "X-Real-IP", desc: "IP spoofing for access control bypass" },
    { name: "X-Forwarded-For", desc: "IP chain manipulation for access control bypass" },
    { name: "True-Client-IP", desc: "Akamai-specific IP override" },
    { name: "Cluster-Client-IP", desc: "Cluster-level IP override" },
    { name: "X-ProxyUser-Ip", desc: "Proxy user IP override" },
    { name: "X-HTTP-Method-Override", desc: "Can change the HTTP method to bypass method restrictions" },
    { name: "X-Method-Override", desc: "Alternative method override header" },
    { name: "X-HTTP-Method", desc: "Method override for REST APIs" }
];

var hiddenQueryParams = [
    { name: "debug", desc: "May enable debug mode with verbose error output" },
    { name: "test", desc: "May enable testing mode with different behavior" },
    { name: "admin", desc: "May enable admin functionality" },
    { name: "internal", desc: "May expose internal endpoints" },
    { name: "verbose", desc: "May enable verbose logging output" },
    { name: "trace", desc: "May enable request tracing" },
    { name: "dev", desc: "May enable development mode" },
    { name: "staging", desc: "May switch to staging environment" },
    { name: "preview", desc: "May enable preview features" },
    { name: "beta", desc: "May enable beta features" },
    { name: "v2", desc: "May access v2 of the API" },
    { name: "format", desc: "May change response format (JSON, XML)" },
    { name: "callback", desc: "JSONP callback — potential XSS if reflected" },
    { name: "jsonp", desc: "JSONP parameter — potential XSS" },
    { name: "_method", desc: "Method override via query parameter" },
    { name: "redirect", desc: "May control redirect destination (open redirect)" },
    { name: "next", desc: "Post-action redirect (open redirect candidate)" },
    { name: "url", desc: "URL parameter — SSRF or open redirect candidate" },
    { name: "return", desc: "Return URL — open redirect candidate" },
    { name: "returnTo", desc: "Return URL — open redirect candidate" },
    { name: "continue", desc: "Continuation URL — open redirect candidate" }
];

var cacheHeaders = [
    "X-Cache", "X-Cache-Hits", "CF-Cache-Status", "X-Varnish",
    "Age", "Cache-Control", "X-CDN", "X-Served-By",
    "X-Timer", "X-Fastly-Request-ID", "X-Amz-Cf-Id"
];

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url || !resp) return [];

        var url = req.url;
        var issues = [];

        // Check if hidden headers appear in the request already
        var detectedHiddenHeaders = [];
        if (req.headers) {
            for (var h = 0; h < hiddenHeaders.length; h++) {
                var val = getHeader(req.headers, hiddenHeaders[h].name);
                if (val) {
                    detectedHiddenHeaders.push(hiddenHeaders[h].name + ": " + val + " (" + hiddenHeaders[h].desc + ")");
                }
            }
        }

        if (detectedHiddenHeaders.length > 0) {
            issues.push({
                name: "Hidden Headers Detected in Request",
                detail: "Request to " + url + " contains " + detectedHiddenHeaders.length + " hidden/override headers:\n  " +
                    detectedHiddenHeaders.join("\n  ") +
                    "\nThese headers may affect server behavior in unexpected ways.",
                severity: "medium",
                confidence: "certain",
                remediation: "Review server handling of these headers. Ensure they are not trusted from external sources.",
                url: url
            });
        }

        // Suggest hidden headers to test
        var untested = [];
        for (var uh = 0; uh < hiddenHeaders.length; uh++) {
            if (!getHeader(req.headers || {}, hiddenHeaders[uh].name)) {
                untested.push("  " + hiddenHeaders[uh].name + " — " + hiddenHeaders[uh].desc);
            }
        }

        if (untested.length > 0 && resp.status >= 200 && resp.status < 400) {
            // Only report for HTML/API responses
            var ct = getHeader(resp.headers, "Content-Type") || "";
            if (ct.indexOf("html") !== -1 || ct.indexOf("json") !== -1 || ct.indexOf("xml") !== -1) {
                issues.push({
                    name: "Hidden Header Candidates",
                    detail: "Suggested hidden headers to test at " + url + ":\n" + untested.join("\n") +
                        "\nSend requests with these headers to discover hidden behavior.",
                    severity: "info",
                    confidence: "tentative",
                    remediation: "Test each header individually and observe response changes.",
                    url: url
                });
            }
        }

        // Detect existing hidden query params
        var qIdx = url.indexOf("?");
        if (qIdx !== -1) {
            var queryStr = url.substring(qIdx + 1);
            for (var qp = 0; qp < hiddenQueryParams.length; qp++) {
                var paramName = hiddenQueryParams[qp].name;
                if (queryStr.indexOf(paramName + "=") !== -1) {
                    issues.push({
                        name: "Hidden Parameter in Use: " + paramName,
                        detail: "Hidden/debug parameter '" + paramName + "' found in request to " + url + ". " +
                            hiddenQueryParams[qp].desc,
                        severity: "medium",
                        confidence: "firm",
                        remediation: "Ensure hidden parameters are not accessible in production. Remove or restrict access.",
                        url: url
                    });
                }
            }
        }

        // Detect cache key behavior
        if (resp.headers) {
            var cacheIndicators = [];
            for (var ci = 0; ci < cacheHeaders.length; ci++) {
                var cacheVal = getHeader(resp.headers, cacheHeaders[ci]);
                if (cacheVal) {
                    cacheIndicators.push(cacheHeaders[ci] + ": " + cacheVal);
                }
            }

            if (cacheIndicators.length > 0) {
                var xCache = getHeader(resp.headers, "X-Cache") || getHeader(resp.headers, "CF-Cache-Status") || "";
                var isHit = xCache.toLowerCase().indexOf("hit") !== -1;

                if (isHit) {
                    issues.push({
                        name: "Cache Detected (Param Mining Target)",
                        detail: "Caching detected at " + url + " with cache HIT. Cache indicators: " +
                            cacheIndicators.join(", ") + ". " +
                            "Test with unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme) to find " +
                            "cache poisoning opportunities via unkeyed inputs.",
                        severity: "info",
                        confidence: "certain",
                        remediation: "Ensure all inputs that affect response content are included in the cache key.",
                        url: url
                    });
                }
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Param Miner] Found " + issues.length + " finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Mine Hidden Parameters", "scan");
callbacks.addContextMenuItem("Test Hidden Headers", "test-headers");
callbacks.addContextMenuItem("Detect Cache Key Manipulation", "test-cache");
callbacks.printOutput("[Param Miner] Extension loaded — " + hiddenHeaders.length + " headers and " + hiddenQueryParams.length + " params ready for discovery");
