// Request Smuggler — HTTP request smuggling detection
// Detects Transfer-Encoding/Content-Length conflicts, TE.CL, CL.TE, and HTTP/2 downgrade patterns.

registerExtenderCallbacks({
    extensionName: "Request Smuggler",
    extensionDescription: "Detects HTTP request smuggling indicators including TE/CL conflicts, TE.CL and CL.TE patterns, and HTTP/2 downgrade opportunities",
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

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        // Check request headers for smuggling indicators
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
            // Check for TE obfuscation techniques
            if (teValue.indexOf("chunked") !== -1 && teValue !== "chunked") {
                obfuscated = true;
            }
            if (teValue.indexOf("\t") !== -1 || teValue.indexOf(" chunked") !== -1) {
                obfuscated = true;
            }
            if (teValue.indexOf(",") !== -1) {
                obfuscated = true; // Multiple TE values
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

        // Check for chunked encoding in response body
        if (resp && resp.body) {
            var body = resp.body;

            // Check for smuggled request indicators in response
            var smuggleIndicators = [
                { pattern: /HTTP\/1\.[01]\s+\d{3}/g, name: "HTTP response line in body" },
                { pattern: /0\r\n\r\n/g, name: "Chunked terminator in body" }
            ];

            for (var si = 0; si < smuggleIndicators.length; si++) {
                smuggleIndicators[si].pattern.lastIndex = 0;
                if (smuggleIndicators[si].pattern.test(body)) {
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
            var server = getHeader(respHeaders, "Server");
            var xPoweredBy = getHeader(respHeaders, "X-Powered-By");
            var xFwdFor = getHeader(respHeaders, "X-Forwarded-For");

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

callbacks.addContextMenuItem("Test HTTP Request Smuggling", "scan");
callbacks.addContextMenuItem("Test TE.CL Desync", "test-tecl");
callbacks.addContextMenuItem("Test CL.TE Desync", "test-clte");
callbacks.printOutput("[Request Smuggler] Extension loaded — monitoring for HTTP request smuggling indicators");
