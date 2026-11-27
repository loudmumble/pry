// Security Headers — Response security header analyzer
// Purely passive: checks each HTTP response for missing or weak security headers.
// Context menu handler fetches the URL and runs the same analysis on demand.

registerExtenderCallbacks({
    extensionName: "Security Headers",
    extensionDescription: "Analyzes HTTP responses for missing or misconfigured security headers",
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

function hasAuthContext(reqHeaders) {
    if (!reqHeaders) return false;
    var keys = Object.keys(reqHeaders);
    for (var i = 0; i < keys.length; i++) {
        var k = keys[i].toLowerCase();
        if (k === "authorization" || k === "cookie") return true;
    }
    return false;
}

// CSP, X-Frame-Options, Referrer-Policy and Permissions-Policy only affect
// documents a browser renders; flagging them on JSON or images is noise.
function isDocument(respHeaders) {
    var ct = (getHeader(respHeaders, "Content-Type") || "").toLowerCase();
    return ct === "" || ct.indexOf("html") !== -1 || ct.indexOf("svg") !== -1;
}

// Core analysis logic shared by passive scanner and active handler
function analyzeSecurityHeaders(respHeaders, respStatus, reqHeaders, url) {
    if (!respHeaders) return [];
    if (respStatus < 200 || respStatus >= 400) return [];

    var issues = [];
    var document = isDocument(respHeaders);
    var https = /^https:/i.test(url || "");

    var csp = getHeader(respHeaders, "Content-Security-Policy");
    if (!csp && document) {
        issues.push({
            name: "Missing Content-Security-Policy Header",
            detail: "The response does not include a Content-Security-Policy header. CSP helps prevent XSS, clickjacking, and other code injection attacks.",
            severity: "medium",
            confidence: "certain",
            remediation: "Implement a Content-Security-Policy header. Start with a report-only policy and gradually tighten restrictions.",
            url: url
        });
    } else if (csp && csp.indexOf("unsafe-inline") !== -1 && csp.indexOf("unsafe-eval") !== -1) {
        issues.push({
            name: "Weak Content-Security-Policy",
            detail: "CSP contains both 'unsafe-inline' and 'unsafe-eval', significantly reducing its effectiveness against XSS. Value: " + csp,
            severity: "low",
            confidence: "certain",
            remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from the CSP. Use nonces or hashes for inline scripts instead.",
            url: url
        });
    }

    var hsts = getHeader(respHeaders, "Strict-Transport-Security");
    if (!https) {
        // HSTS is ignored on plain HTTP responses.
    } else if (!hsts) {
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

    var xcto = getHeader(respHeaders, "X-Content-Type-Options");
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

    var xfo = getHeader(respHeaders, "X-Frame-Options");
    var frameAncestors = csp && /frame-ancestors/i.test(csp);
    if (!document || frameAncestors) {
        // Not framed by browsers, or CSP frame-ancestors already covers it.
    } else if (!xfo) {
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

    if (document && !getHeader(respHeaders, "Referrer-Policy")) {
        issues.push({
            name: "Missing Referrer-Policy Header",
            detail: "Without Referrer-Policy, the browser may leak sensitive URL information in the Referer header when navigating to external sites.",
            severity: "low",
            confidence: "certain",
            remediation: "Add 'Referrer-Policy: strict-origin-when-cross-origin' or a more restrictive policy.",
            url: url
        });
    }

    if (document && !getHeader(respHeaders, "Permissions-Policy")) {
        issues.push({
            name: "Missing Permissions-Policy Header",
            detail: "Without Permissions-Policy (formerly Feature-Policy), the page does not restrict access to browser features like camera, microphone, or geolocation.",
            severity: "info",
            confidence: "certain",
            remediation: "Add a Permissions-Policy header to restrict unnecessary browser feature access.",
            url: url
        });
    }

    if (hasAuthContext(reqHeaders)) {
        var cacheControl = getHeader(respHeaders, "Cache-Control");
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

    var setCookie = getHeader(respHeaders, "Set-Cookie");
    if (setCookie) {
        var cookieLower = setCookie.toLowerCase();
        var cookieFlags = [];
        if (https && !/;\s*secure\b/.test(cookieLower)) cookieFlags.push("Secure");
        if (!/;\s*httponly\b/.test(cookieLower)) cookieFlags.push("HttpOnly");
        if (!/;\s*samesite=/.test(cookieLower)) cookieFlags.push("SameSite");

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

    return issues;
}

// ========== PASSIVE DETECTION ==========

var reportedPerHost = {};
var reportedCount = 0;

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.headers) return [];
        var url = req ? req.url || "" : "";
        var found = analyzeSecurityHeaders(resp.headers, resp.status, req ? req.headers : null, url);
        // Missing headers are a site-wide setting: report each once per host.
        var hostMatch = /^https?:\/\/([^\/?#]+)/i.exec(url);
        var host = hostMatch ? hostMatch[1].toLowerCase() : url;
        var issues = [];
        for (var fi = 0; fi < found.length; fi++) {
            var key = host + "|" + found[fi].name;
            if (reportedPerHost[key]) continue;
            reportedPerHost[key] = true;
            reportedCount++;
            issues.push(found[fi]);
        }
        if (reportedCount > 5000) { reportedPerHost = {}; reportedCount = 0; }

        if (issues.length > 0) {
            callbacks.printOutput("[Security Headers] Found " + issues.length + " issue(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLER ==========

callbacks.addContextMenuItem("Check Security Headers", "check-headers");
callbacks.registerContextMenuHandler("check-headers", function(targetURL, requestData) {
    callbacks.printOutput("\n[Security Headers] === Checking Security Headers at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var resp = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    if (!resp || !resp.status) {
        callbacks.printOutput("[Security Headers] ERROR: Could not reach target.");
        return null;
    }

    callbacks.printOutput("[Security Headers] Response: HTTP " + resp.status);

    // List all security-relevant headers found
    var secHeaders = [
        "Content-Security-Policy", "Content-Security-Policy-Report-Only",
        "Strict-Transport-Security", "X-Content-Type-Options",
        "X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
        "X-XSS-Protection", "Cache-Control", "Pragma",
        "Cross-Origin-Embedder-Policy", "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy"
    ];

    callbacks.printOutput("[Security Headers] --- Header Inventory ---");
    var present = 0;
    var missing = 0;
    for (var s = 0; s < secHeaders.length; s++) {
        var val = getHeader(resp.headers, secHeaders[s]);
        if (val) {
            callbacks.printOutput("[Security Headers]   PRESENT: " + secHeaders[s] + ": " + val);
            present++;
        } else {
            callbacks.printOutput("[Security Headers]   MISSING: " + secHeaders[s]);
            missing++;
        }
    }
    callbacks.printOutput("[Security Headers] Summary: " + present + " present, " + missing + " missing out of " + secHeaders.length + " checked");

    // Run full analysis
    var issues = analyzeSecurityHeaders(resp.headers, resp.status, originalHeaders, targetURL);

    callbacks.printOutput("[Security Headers] --- Analysis Results ---");
    for (var i = 0; i < issues.length; i++) {
        var issue = issues[i];
        callbacks.printOutput("[Security Headers] " + issue.severity.toUpperCase() + ": " + issue.name);
        if (issue.severity !== "info") {
            helpers.reportFinding(issue.name, issue.severity, issue.detail, targetURL);
        }
    }

    if (issues.length === 0) {
        callbacks.printOutput("[Security Headers] All checked security headers are properly configured.");
    }

    callbacks.printOutput("[Security Headers] === Check complete: " + issues.length + " issue(s) ===\n");
    return issues.length > 0 ? issues : null;
});

callbacks.printOutput("[Security Headers] Extension loaded — passive header analysis + on-demand security header check");
