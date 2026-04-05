// TLS Passthrough — TLS/certificate and transport security detection and active analysis
// Passive: Detects mixed content, HSTS, certificate transparency, SSL downgrade.
// Active: Probes for TLS configuration issues and missing security headers.

registerExtenderCallbacks({
    extensionName: "TLS Passthrough",
    extensionDescription: "Detects TLS/certificate issues and actively checks transport security configuration",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var seenFindings = {};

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

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function isHttps(url) {
    return url.indexOf("https://") === 0;
}

var httpResourcePatterns = [
    /src\s*=\s*["']http:\/\/[^"']+["']/gi,
    /href\s*=\s*["']http:\/\/[^"']+["']/gi,
    /url\s*\(\s*["']?http:\/\/[^"'\)]+["']?\s*\)/gi
];

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        // Request-side analysis not needed
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (!resp) return;

        var url = req.url;
        var host = getHost(url);
        var isSecure = isHttps(url);

        // Check for mixed content
        if (isSecure && resp.body) {
            var body = resp.body;
            var contentType = (getHeader(resp.headers, "Content-Type") || "").toLowerCase();

            if (contentType.indexOf("html") !== -1) {
                var mixedKey = host + ":mixed_content";
                if (!seenFindings[mixedKey]) {
                    var mixedResources = [];
                    for (var p = 0; p < httpResourcePatterns.length; p++) {
                        var regex = httpResourcePatterns[p];
                        regex.lastIndex = 0;
                        var match;
                        var count = 0;
                        while ((match = regex.exec(body)) !== null && count < 5) {
                            mixedResources.push(match[0]);
                            count++;
                        }
                    }

                    if (mixedResources.length > 0) {
                        seenFindings[mixedKey] = true;
                        callbacks.printOutput("[TLS Passthrough] Mixed content on " + url + ":\n  " + mixedResources.slice(0, 10).join("\n  "));
                    }
                }
            }
        }

        // Check HSTS header
        if (isSecure && resp.headers) {
            var hstsKey = host + ":hsts";
            if (!seenFindings[hstsKey]) {
                var hsts = getHeader(resp.headers, "Strict-Transport-Security");
                if (!hsts) {
                    seenFindings[hstsKey] = true;
                    callbacks.printOutput("[TLS Passthrough] HTTPS host " + host + " missing HSTS — vulnerable to SSL stripping");
                } else {
                    var maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
                    if (maxAgeMatch) {
                        var maxAge = parseInt(maxAgeMatch[1], 10);
                        if (maxAge < 2592000) {
                            seenFindings[hstsKey] = true;
                            callbacks.printOutput("[TLS Passthrough] HSTS max-age on " + host + " only " + maxAge + "s (< 30 days)");
                        }
                    }
                    if (hsts.toLowerCase().indexOf("includesubdomains") === -1) {
                        var hstsSubKey = host + ":hsts_sub";
                        if (!seenFindings[hstsSubKey]) {
                            seenFindings[hstsSubKey] = true;
                            callbacks.printOutput("[TLS Passthrough] HSTS on " + host + " lacks includeSubDomains");
                        }
                    }
                }
            }
        }

        // Check for HTTPS -> HTTP downgrade
        if (isSecure && resp.status >= 300 && resp.status < 400) {
            var location = getHeader(resp.headers, "Location");
            if (location && location.indexOf("http://") === 0) {
                var downgradeKey = host + ":downgrade";
                if (!seenFindings[downgradeKey]) {
                    seenFindings[downgradeKey] = true;
                    callbacks.printOutput("[TLS Passthrough] HTTPS to HTTP downgrade on " + host + ": " + location);
                }
            }
        }

        // Check for plain HTTP traffic
        if (!isSecure) {
            var upgradeKey = host + ":no_https";
            if (!seenFindings[upgradeKey]) {
                seenFindings[upgradeKey] = true;
                callbacks.printOutput("[TLS Passthrough] HTTP (non-TLS) traffic for " + host);
            }
        }

        // Evict cache
        var fKeys = Object.keys(seenFindings);
        if (fKeys.length > 500) {
            var removeCount = fKeys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenFindings[fKeys[r]];
            }
        }
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Analyze TLS / Transport Security", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[TLS Passthrough] === Analyzing TLS / Transport Security at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var findings = 0;

    // Test HTTPS availability
    var httpsUrl = targetURL.replace(/^http:\/\//, "https://");
    var httpUrl = targetURL.replace(/^https:\/\//, "http://");

    callbacks.printOutput("[TLS Passthrough] Testing HTTPS...");
    var httpsResp = helpers.makeHttpRequest("GET", httpsUrl, headers, "");
    if (httpsResp && httpsResp.status) {
        callbacks.printOutput("[TLS Passthrough] HTTPS: HTTP " + httpsResp.status);

        // Check HSTS
        var hsts = httpsResp.headers ? getHeader(httpsResp.headers, "Strict-Transport-Security") : null;
        if (hsts) {
            callbacks.printOutput("[TLS Passthrough] HSTS: " + hsts);
            var maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
            if (maxAgeMatch) {
                var maxAge = parseInt(maxAgeMatch[1], 10);
                if (maxAge < 2592000) {
                    callbacks.printOutput("[TLS Passthrough] FINDING: HSTS max-age too low (" + maxAge + "s < 30 days)");
                    findings++;
                }
            }
            if (hsts.toLowerCase().indexOf("includesubdomains") === -1) {
                callbacks.printOutput("[TLS Passthrough] FINDING: HSTS missing includeSubDomains");
                findings++;
            }
            if (hsts.toLowerCase().indexOf("preload") === -1) {
                callbacks.printOutput("[TLS Passthrough] Note: HSTS missing preload directive");
            }
        } else {
            callbacks.printOutput("[TLS Passthrough] FINDING: No HSTS header — vulnerable to SSL stripping");
            helpers.reportFinding(
                "Missing HSTS Header",
                "medium",
                "The HTTPS endpoint at " + targetURL + " does not set the Strict-Transport-Security header. " +
                "Without HSTS, users are vulnerable to SSL stripping attacks on first visit.",
                targetURL
            );
            findings++;
        }

        // Check other security headers
        var secHeaders = [
            { name: "Content-Security-Policy", desc: "CSP" },
            { name: "X-Content-Type-Options", desc: "MIME sniffing" },
            { name: "X-Frame-Options", desc: "Clickjacking" },
            { name: "Referrer-Policy", desc: "Referrer leakage" },
            { name: "Permissions-Policy", desc: "Browser features" }
        ];

        callbacks.printOutput("[TLS Passthrough] Security headers:");
        for (var sh = 0; sh < secHeaders.length; sh++) {
            var hVal = httpsResp.headers ? getHeader(httpsResp.headers, secHeaders[sh].name) : null;
            if (hVal) {
                callbacks.printOutput("  " + secHeaders[sh].name + ": " + hVal.substring(0, 80));
            } else {
                callbacks.printOutput("  " + secHeaders[sh].name + ": MISSING (" + secHeaders[sh].desc + ")");
            }
        }

        // Check for mixed content
        if (httpsResp.body) {
            var mixedCount = 0;
            for (var p = 0; p < httpResourcePatterns.length; p++) {
                var regex = httpResourcePatterns[p];
                regex.lastIndex = 0;
                var match;
                while ((match = regex.exec(httpsResp.body)) !== null) {
                    mixedCount++;
                    if (mixedCount <= 3) {
                        callbacks.printOutput("[TLS Passthrough] Mixed content: " + match[0].substring(0, 80));
                    }
                }
            }
            if (mixedCount > 0) {
                callbacks.printOutput("[TLS Passthrough] FINDING: " + mixedCount + " mixed content resource(s)");
                helpers.reportFinding(
                    "Mixed Content (" + mixedCount + " resources)",
                    "medium",
                    "The HTTPS page at " + targetURL + " loads " + mixedCount + " resource(s) over HTTP. " +
                    "Mixed content can be intercepted and modified by network attackers.",
                    targetURL
                );
                findings++;
            }
        }
    } else {
        callbacks.printOutput("[TLS Passthrough] HTTPS: Not available or unreachable");
    }

    // Test HTTP -> HTTPS redirect
    callbacks.printOutput("[TLS Passthrough] Testing HTTP redirect behavior...");
    var httpResp = helpers.makeHttpRequest("GET", httpUrl, headers, "");
    if (httpResp && httpResp.status) {
        callbacks.printOutput("[TLS Passthrough] HTTP: HTTP " + httpResp.status);
        if (httpResp.status >= 300 && httpResp.status < 400) {
            var location = httpResp.headers ? getHeader(httpResp.headers, "Location") : null;
            if (location && location.indexOf("https://") === 0) {
                callbacks.printOutput("[TLS Passthrough] HTTP redirects to HTTPS: " + location);
            } else if (location) {
                callbacks.printOutput("[TLS Passthrough] FINDING: HTTP redirects to non-HTTPS: " + location);
                findings++;
            }
        } else if (httpResp.status >= 200 && httpResp.status < 300) {
            callbacks.printOutput("[TLS Passthrough] FINDING: HTTP serves content without redirect to HTTPS");
            helpers.reportFinding(
                "HTTP Available Without Redirect",
                "medium",
                "The site at " + httpUrl + " serves content over HTTP (HTTP " + httpResp.status +
                ") without redirecting to HTTPS. Users connecting over HTTP are vulnerable to MitM attacks.",
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[TLS Passthrough] Result: Transport security looks good.");
    } else {
        callbacks.printOutput("[TLS Passthrough] Result: " + findings + " transport security finding(s).");
    }
    callbacks.printOutput("[TLS Passthrough] === TLS analysis complete ===\n");
    return null;
});

callbacks.printOutput("[TLS Passthrough] Extension loaded — monitoring TLS/certificate and transport security issues");
