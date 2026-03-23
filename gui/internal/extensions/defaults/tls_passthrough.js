// TLS Passthrough — TLS/certificate and transport security detection
// Detects self-signed cert indicators, mixed content, certificate transparency,
// and HSTS headers from proxied traffic.

registerExtenderCallbacks({
    extensionName: "TLS Passthrough",
    extensionDescription: "Detects TLS/certificate issues: mixed content, HSTS, certificate transparency, and transport security problems",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

// Patterns for HTTP resource references within HTTPS pages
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

        // Check for mixed content (HTTP resources loaded from HTTPS page)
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
                        var resourceList = mixedResources.slice(0, 10).join("\n  ");
                        callbacks.printOutput("[TLS Passthrough] Mixed content detected on HTTPS page " + url + ":\n  " + resourceList);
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
                    callbacks.printOutput("[TLS Passthrough] HTTPS host " + host + " missing HSTS header — vulnerable to SSL stripping");
                } else {
                    var maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
                    if (maxAgeMatch) {
                        var maxAge = parseInt(maxAgeMatch[1], 10);
                        if (maxAge < 2592000) { // Less than 30 days
                            seenFindings[hstsKey] = true;
                            callbacks.printOutput("[TLS Passthrough] HSTS max-age on " + host + " is only " + maxAge + "s (< 30 days) — consider increasing");
                        }
                    }
                    if (hsts.toLowerCase().indexOf("includesubdomains") === -1) {
                        var hstsSubKey = host + ":hsts_sub";
                        if (!seenFindings[hstsSubKey]) {
                            seenFindings[hstsSubKey] = true;
                            callbacks.printOutput("[TLS Passthrough] HSTS on " + host + " lacks includeSubDomains — subdomains not protected");
                        }
                    }
                }
            }
        }

        // Check for Certificate Transparency headers
        if (isSecure && resp.headers) {
            var ctKey = host + ":ct";
            if (!seenFindings[ctKey]) {
                var expectCT = getHeader(resp.headers, "Expect-CT");
                var sctHeader = getHeader(resp.headers, "X-Certificate-Transparency");
                if (!expectCT && !sctHeader) {
                    seenFindings[ctKey] = true;
                    callbacks.printOutput("[TLS Passthrough] No Certificate Transparency headers on " + host + " (Expect-CT / X-Certificate-Transparency)");
                }
            }
        }

        // Check for self-signed cert indicators in headers
        if (resp.headers) {
            var selfSignedKey = host + ":selfsigned";
            if (!seenFindings[selfSignedKey]) {
                // Some proxies add these headers
                var sslVerify = getHeader(resp.headers, "X-SSL-Verify");
                var sslError = getHeader(resp.headers, "X-SSL-Error");
                if (sslVerify && sslVerify.toLowerCase().indexOf("fail") !== -1) {
                    seenFindings[selfSignedKey] = true;
                    callbacks.printOutput("[TLS Passthrough] SSL verification failure indicated for " + host + ": X-SSL-Verify=" + sslVerify);
                }
                if (sslError) {
                    seenFindings[selfSignedKey] = true;
                    callbacks.printOutput("[TLS Passthrough] SSL error header for " + host + ": " + sslError);
                }
            }
        }

        // Check for HTTP -> HTTPS upgrade indicators
        if (!isSecure) {
            var upgradeKey = host + ":no_https";
            if (!seenFindings[upgradeKey]) {
                seenFindings[upgradeKey] = true;
                callbacks.printOutput("[TLS Passthrough] HTTP (non-TLS) traffic detected for " + host + " — check if HTTPS is available");
            }
        }

        // Check for insecure redirect (HTTPS -> HTTP)
        if (isSecure && resp.status >= 300 && resp.status < 400) {
            var location = getHeader(resp.headers, "Location");
            if (location && location.indexOf("http://") === 0) {
                var downgradeKey = host + ":downgrade";
                if (!seenFindings[downgradeKey]) {
                    seenFindings[downgradeKey] = true;
                    callbacks.printOutput("[TLS Passthrough] HTTPS to HTTP downgrade redirect on " + host + ": " + location + " — potential SSL stripping");
                }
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

callbacks.addContextMenuItem("Analyze TLS / Certificate", "scan");
callbacks.addContextMenuItem("Detect Weak Cipher Suites", "test-ciphers");
callbacks.addContextMenuItem("Check Certificate Validity", "test-cert");
callbacks.printOutput("[TLS Passthrough] Extension loaded — monitoring TLS/certificate and transport security issues");
