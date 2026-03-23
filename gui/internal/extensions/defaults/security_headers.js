// Security Headers — Response security header analyzer
// Checks each HTTP response for missing or weak security headers.

registerExtenderCallbacks({
    extensionName: "Security Headers",
    extensionDescription: "Analyzes HTTP responses for missing or misconfigured security headers",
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

function hasAuthContext(reqHeaders) {
    if (!reqHeaders) return false;
    var keys = Object.keys(reqHeaders);
    for (var i = 0; i < keys.length; i++) {
        var k = keys[i].toLowerCase();
        if (k === "authorization" || k === "cookie") return true;
    }
    return false;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.headers) return [];
        if (resp.status < 200 || resp.status >= 400) return [];

        var issues = [];
        var url = req.url || "";

        var csp = getHeader(resp.headers, "Content-Security-Policy");
        if (!csp) {
            issues.push({
                name: "Missing Content-Security-Policy Header",
                detail: "The response does not include a Content-Security-Policy header. CSP helps prevent XSS, clickjacking, and other code injection attacks.",
                severity: "medium",
                confidence: "certain",
                remediation: "Implement a Content-Security-Policy header. Start with a report-only policy and gradually tighten restrictions.",
                url: url
            });
        } else if (csp.indexOf("unsafe-inline") !== -1 && csp.indexOf("unsafe-eval") !== -1) {
            issues.push({
                name: "Weak Content-Security-Policy",
                detail: "CSP contains both 'unsafe-inline' and 'unsafe-eval', significantly reducing its effectiveness against XSS. Value: " + csp,
                severity: "low",
                confidence: "certain",
                remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from the CSP. Use nonces or hashes for inline scripts instead.",
                url: url
            });
        }

        var hsts = getHeader(resp.headers, "Strict-Transport-Security");
        if (!hsts) {
            issues.push({
                name: "Missing Strict-Transport-Security Header",
                detail: "The response does not include an HSTS header, making the application vulnerable to SSL stripping attacks.",
                severity: "medium",
                confidence: "certain",
                remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
                url: url
            });
        } else {
            var maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
            if (maxAgeMatch && parseInt(maxAgeMatch[1], 10) < 31536000) {
                issues.push({
                    name: "Weak HSTS max-age Value",
                    detail: "HSTS max-age is " + maxAgeMatch[1] + " seconds (less than 1 year). Recommended minimum is 31536000 (1 year).",
                    severity: "low",
                    confidence: "certain",
                    remediation: "Set HSTS max-age to at least 31536000 (1 year).",
                    url: url
                });
            }
        }

        var xcto = getHeader(resp.headers, "X-Content-Type-Options");
        if (!xcto) {
            issues.push({
                name: "Missing X-Content-Type-Options Header",
                detail: "Without 'X-Content-Type-Options: nosniff', browsers may MIME-sniff responses, potentially executing malicious content.",
                severity: "low",
                confidence: "certain",
                remediation: "Add 'X-Content-Type-Options: nosniff' header.",
                url: url
            });
        }

        var xfo = getHeader(resp.headers, "X-Frame-Options");
        if (!xfo) {
            issues.push({
                name: "Missing X-Frame-Options Header",
                detail: "Without X-Frame-Options, the page may be embedded in iframes, enabling clickjacking attacks.",
                severity: "medium",
                confidence: "certain",
                remediation: "Add 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' header.",
                url: url
            });
        } else {
            var xfoUpper = xfo.toUpperCase();
            if (xfoUpper !== "DENY" && xfoUpper !== "SAMEORIGIN" && xfoUpper.indexOf("ALLOW-FROM") === -1) {
                issues.push({
                    name: "Invalid X-Frame-Options Value",
                    detail: "X-Frame-Options has an invalid value: '" + xfo + "'. Must be DENY, SAMEORIGIN, or ALLOW-FROM.",
                    severity: "low",
                    confidence: "certain",
                    remediation: "Set X-Frame-Options to 'DENY' or 'SAMEORIGIN'.",
                    url: url
                });
            }
        }

        if (!getHeader(resp.headers, "Referrer-Policy")) {
            issues.push({
                name: "Missing Referrer-Policy Header",
                detail: "Without Referrer-Policy, the browser may leak sensitive URL information in the Referer header when navigating to external sites.",
                severity: "low",
                confidence: "certain",
                remediation: "Add 'Referrer-Policy: strict-origin-when-cross-origin' or a more restrictive policy.",
                url: url
            });
        }

        if (!getHeader(resp.headers, "Permissions-Policy")) {
            issues.push({
                name: "Missing Permissions-Policy Header",
                detail: "Without Permissions-Policy (formerly Feature-Policy), the page does not restrict access to browser features like camera, microphone, or geolocation.",
                severity: "info",
                confidence: "certain",
                remediation: "Add a Permissions-Policy header to restrict unnecessary browser feature access.",
                url: url
            });
        }

        if (hasAuthContext(req.headers)) {
            var cacheControl = getHeader(resp.headers, "Cache-Control");
            if (!cacheControl || cacheControl.indexOf("no-store") === -1) {
                issues.push({
                    name: "Sensitive Response May Be Cached",
                    detail: "Response to an authenticated request lacks 'Cache-Control: no-store'. Sensitive data may be cached by browsers or proxies.",
                    severity: "low",
                    confidence: "tentative",
                    remediation: "Add 'Cache-Control: no-store' for responses containing sensitive or authenticated data.",
                    url: url
                });
            }
        }

        var setCookie = getHeader(resp.headers, "Set-Cookie");
        if (setCookie) {
            var cookieLower = setCookie.toLowerCase();
            var cookieFlags = [];
            if (cookieLower.indexOf("secure") === -1) cookieFlags.push("Secure");
            if (cookieLower.indexOf("httponly") === -1) cookieFlags.push("HttpOnly");
            if (cookieLower.indexOf("samesite") === -1) cookieFlags.push("SameSite");

            if (cookieFlags.length > 0) {
                issues.push({
                    name: "Cookie Missing Security Flags: " + cookieFlags.join(", "),
                    detail: "Set-Cookie header is missing: " + cookieFlags.join(", ") + ". Cookie value: " + setCookie.substring(0, setCookie.indexOf("=") + 1) + "...",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Add " + cookieFlags.join(", ") + " flag(s) to the Set-Cookie header.",
                    url: url
                });
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Security Headers] Found " + issues.length + " issue(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Check Security Headers", "scan");
callbacks.addContextMenuItem("Detect Missing CSP", "test-csp");
callbacks.addContextMenuItem("Check HSTS Configuration", "test-hsts");
callbacks.printOutput("[Security Headers] Extension loaded — analyzing response security headers");
