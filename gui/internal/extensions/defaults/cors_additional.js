// CORS Additional — Advanced CORS misconfiguration detection
// Checks for null origin, regex bypass, subdomain wildcard, credential+wildcard, and pre-flight cache poisoning.

registerExtenderCallbacks({
    extensionName: "CORS Additional",
    extensionDescription: "Advanced CORS misconfiguration detection including null origin, regex bypass, subdomain wildcards, and pre-flight cache poisoning",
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

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.headers) return [];
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
        var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");
        var acam = getHeader(resp.headers, "Access-Control-Allow-Methods");
        var acah = getHeader(resp.headers, "Access-Control-Allow-Headers");
        var acma = getHeader(resp.headers, "Access-Control-Max-Age");
        var reqOrigin = getHeader(req.headers, "Origin");

        if (!acao) return [];

        // Check for null origin acceptance
        if (acao.toLowerCase() === "null") {
            issues.push({
                name: "CORS Null Origin Accepted",
                detail: "The server at " + url + " accepts 'null' as a valid origin (Access-Control-Allow-Origin: null). " +
                    "Sandboxed iframes, data: URIs, and local files send Origin: null, allowing attackers " +
                    "to craft requests from these contexts to steal data." +
                    (acac && acac.toLowerCase() === "true" ? " Combined with Access-Control-Allow-Credentials: true, this is critically exploitable." : ""),
                severity: "high",
                confidence: "certain",
                remediation: "Never allow 'null' as a valid origin. Implement a strict whitelist of allowed origins.",
                url: url
            });
        }

        // Check for wildcard with credentials
        if (acao === "*" && acac && acac.toLowerCase() === "true") {
            issues.push({
                name: "CORS Wildcard with Credentials",
                detail: "The server at " + url + " sets Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. " +
                    "While browsers block this combination, some implementations may incorrectly handle it or the server " +
                    "may reflect the Origin header as a workaround.",
                severity: "high",
                confidence: "firm",
                remediation: "Do not use wildcard (*) origin with credentials. Implement origin validation with a whitelist.",
                url: url
            });
        }

        // Check for origin reflection (potential regex bypass)
        if (reqOrigin && acao === reqOrigin && acac && acac.toLowerCase() === "true") {
            // The server reflects the Origin header — check if it validates properly
            var host = req.host || "";

            // Check if origin might be accepted without proper validation
            // This is a tentative finding — the real test is sending a malicious origin
            issues.push({
                name: "CORS Origin Reflection with Credentials",
                detail: "The server at " + url + " reflects the request Origin header (" + reqOrigin + ") in " +
                    "Access-Control-Allow-Origin with credentials enabled. " +
                    "Test with attacker-controlled origins to verify if validation can be bypassed:\n" +
                    "  - " + host + ".attacker.com (subdomain prefix)\n" +
                    "  - attacker-" + host + " (prefix injection)\n" +
                    "  - attacker.com/?" + host + " (path confusion)\n" +
                    "  - " + host.replace(".", "x") + " (regex dot bypass)",
                severity: "medium",
                confidence: "tentative",
                remediation: "Implement strict origin validation using exact string matching against a whitelist of allowed origins.",
                url: url
            });
        }

        // Check for subdomain wildcard patterns
        if (acao && acao !== "*") {
            // Check if ACAO contains a partial domain that suggests subdomain wildcarding
            var acaoLower = acao.toLowerCase();
            if (acaoLower.indexOf("*") !== -1 && acaoLower !== "*") {
                issues.push({
                    name: "CORS Subdomain Wildcard Pattern",
                    detail: "The Access-Control-Allow-Origin header at " + url + " contains a wildcard subdomain pattern: " +
                        acao + ". If any subdomain is compromised (XSS, subdomain takeover), the CORS policy is bypassed.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Avoid wildcard subdomain patterns. Use explicit origin whitelisting.",
                    url: url
                });
            }
        }

        // Check for overly long Access-Control-Max-Age (pre-flight cache poisoning)
        if (acma) {
            var maxAge = parseInt(acma, 10);
            if (maxAge > 86400) {
                issues.push({
                    name: "CORS Pre-flight Cache Long Duration",
                    detail: "Access-Control-Max-Age at " + url + " is set to " + acma + " seconds (" +
                        Math.floor(maxAge / 3600) + " hours). Long pre-flight cache durations can be exploited " +
                        "for cache poisoning if CORS configuration changes are not immediately effective.",
                    severity: "medium",
                    confidence: "tentative",
                    remediation: "Set Access-Control-Max-Age to a reasonable value (3600 seconds / 1 hour max recommended).",
                    url: url
                });
            }
        }

        // Check for dangerous allowed methods
        if (acam) {
            var dangerousMethods = [];
            var methods = acam.toUpperCase().split(",");
            for (var m = 0; m < methods.length; m++) {
                var method = methods[m].replace(/^\s+/, "").replace(/\s+$/, "");
                if (method === "PUT" || method === "DELETE" || method === "PATCH") {
                    dangerousMethods.push(method);
                }
            }
            if (dangerousMethods.length > 0 && acao !== "*") {
                issues.push({
                    name: "CORS Allows Dangerous Methods",
                    detail: "CORS policy at " + url + " allows dangerous HTTP methods: " + dangerousMethods.join(", ") + ". " +
                        "Combined with origin " + acao + " and " +
                        (acac ? "credentials enabled" : "no credentials") + ".",
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Only allow the minimum required HTTP methods in Access-Control-Allow-Methods.",
                    url: url
                });
            }
        }

        // Check for overly permissive allowed headers
        if (acah) {
            var sensitiveAllowed = [];
            var allowedHeaders = acah.toLowerCase().split(",");
            var sensitiveHeaderNames = ["authorization", "cookie", "x-csrf-token", "x-api-key"];
            for (var ah = 0; ah < allowedHeaders.length; ah++) {
                var hdr = allowedHeaders[ah].replace(/^\s+/, "").replace(/\s+$/, "");
                for (var sh = 0; sh < sensitiveHeaderNames.length; sh++) {
                    if (hdr === sensitiveHeaderNames[sh]) {
                        sensitiveAllowed.push(hdr);
                    }
                }
            }
            if (sensitiveAllowed.length > 0) {
                issues.push({
                    name: "CORS Allows Sensitive Headers",
                    detail: "CORS policy at " + url + " allows sensitive headers in cross-origin requests: " +
                        sensitiveAllowed.join(", ") + ". This could facilitate cross-origin credential theft.",
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Restrict Access-Control-Allow-Headers to only the headers actually needed by legitimate cross-origin requests.",
                    url: url
                });
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[CORS Additional] Found " + issues.length + " CORS finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Scan CORS Misconfigurations", "scan");
callbacks.addContextMenuItem("Test Null Origin", "test-null-origin");
callbacks.addContextMenuItem("Test Subdomain Wildcard", "test-subdomain");
callbacks.printOutput("[CORS Additional] Extension loaded — analyzing advanced CORS configurations");
