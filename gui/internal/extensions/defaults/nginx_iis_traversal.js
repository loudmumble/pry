// NGINX/IIS Traversal — Server-specific path traversal detection
// Checks for NGINX alias misconfiguration, IIS short names, IIS tilde enumeration,
// Apache mod_rewrite bypass, Tomcat path parameter bypass patterns.

registerExtenderCallbacks({
    extensionName: "NGINX/IIS Traversal",
    extensionDescription: "Detects server-specific path traversal patterns: NGINX alias, IIS short names, Tomcat path params, Apache rewrite bypass",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenPaths = {};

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

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function detectServerType(resp) {
    if (!resp || !resp.headers) return "unknown";
    var server = getHeader(resp.headers, "Server") || "";
    server = server.toLowerCase();
    if (server.indexOf("nginx") !== -1) return "nginx";
    if (server.indexOf("iis") !== -1 || server.indexOf("microsoft") !== -1) return "iis";
    if (server.indexOf("apache") !== -1) return "apache";
    if (server.indexOf("tomcat") !== -1) return "tomcat";

    // Check for IIS-specific headers
    if (getHeader(resp.headers, "X-Powered-By")) {
        var xpb = getHeader(resp.headers, "X-Powered-By").toLowerCase();
        if (xpb.indexOf("asp.net") !== -1) return "iis";
    }

    return "unknown";
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var baseUrl = getBaseUrl(url);
        var serverType = detectServerType(resp);

        // Skip static assets
        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return [];

        var pathKey = host + ":" + path;
        if (seenPaths[pathKey]) return [];
        seenPaths[pathKey] = true;

        var issues = [];
        var traversalCandidates = [];

        // NGINX alias traversal — if path has trailing content after a directory
        if (serverType === "nginx" || serverType === "unknown") {
            var pathParts = path.split("/");
            for (var i = 1; i < pathParts.length; i++) {
                if (pathParts[i] && pathParts[i].length > 0) {
                    var dirPath = pathParts.slice(0, i + 1).join("/");
                    // NGINX alias misconfiguration: /dir../
                    traversalCandidates.push({
                        technique: "NGINX Alias Traversal",
                        path: dirPath + "../",
                        description: "NGINX alias misconfiguration allows directory escape when location block lacks trailing slash"
                    });
                    traversalCandidates.push({
                        technique: "NGINX Alias Traversal",
                        path: dirPath + "..%2f",
                        description: "URL-encoded variant of NGINX alias traversal"
                    });
                    break;
                }
            }
        }

        // IIS short name / tilde enumeration
        if (serverType === "iis" || serverType === "unknown") {
            var dirBase = path.substring(0, path.lastIndexOf("/") + 1);
            traversalCandidates.push({
                technique: "IIS Tilde Enumeration",
                path: dirBase + "~1",
                description: "IIS 8.3 short filename enumeration — check for 404 vs other responses to enumerate files"
            });
            traversalCandidates.push({
                technique: "IIS Short Name",
                path: dirBase + "*~1*",
                description: "IIS short name wildcard — may reveal hidden files via 8.3 naming convention"
            });
            traversalCandidates.push({
                technique: "IIS Path Traversal",
                path: path + "..\\",
                description: "Backslash traversal specific to IIS/Windows path handling"
            });
            traversalCandidates.push({
                technique: "IIS Path Traversal",
                path: path + "..%5c",
                description: "URL-encoded backslash traversal for IIS"
            });
        }

        // Apache mod_rewrite bypass
        if (serverType === "apache" || serverType === "unknown") {
            traversalCandidates.push({
                technique: "Apache mod_rewrite Bypass",
                path: path + "%0a",
                description: "Newline injection to bypass mod_rewrite rules"
            });
            traversalCandidates.push({
                technique: "Apache mod_rewrite Bypass",
                path: path.replace(/\/$/, "") + ".php/",
                description: "Extension appending to bypass rewrite rules that filter by extension"
            });
        }

        // Tomcat path parameter bypass
        if (serverType === "tomcat" || serverType === "unknown") {
            traversalCandidates.push({
                technique: "Tomcat Path Parameter",
                path: path.replace(/\/$/, "") + ";foo=bar/../" + path,
                description: "Tomcat path parameter (;) bypass — Tomcat processes path parameters before routing"
            });
            traversalCandidates.push({
                technique: "Tomcat Path Parameter",
                path: path + "..;/",
                description: "Tomcat ..;/ traversal — semicolon acts as path parameter delimiter"
            });
            traversalCandidates.push({
                technique: "Tomcat Path Parameter",
                path: path + ";jsessionid=test/../",
                description: "Tomcat JSESSIONID path parameter used for traversal"
            });
        }

        // Universal traversal candidates
        traversalCandidates.push({
            technique: "Dot-Segment Bypass",
            path: path.replace(/\/$/, "") + "/./",
            description: "Dot-segment path normalization bypass"
        });
        traversalCandidates.push({
            technique: "Double-URL Encoding",
            path: path + "..%252f",
            description: "Double URL-encoded traversal — bypasses single-decode WAF rules"
        });
        traversalCandidates.push({
            technique: "UTF-8 Overlong",
            path: path + "..%c0%af",
            description: "UTF-8 overlong encoding of / character for traversal"
        });

        if (traversalCandidates.length > 0) {
            var candidateList = "";
            for (var c = 0; c < traversalCandidates.length; c++) {
                var tc = traversalCandidates[c];
                candidateList = candidateList + "  [" + tc.technique + "] " + baseUrl + tc.path + "\n    " + tc.description + "\n";
            }

            var detectedServer = serverType !== "unknown" ? " (detected: " + serverType + ")" : "";

            issues.push({
                name: "Server Path Traversal Candidates" + detectedServer,
                detail: "For " + url + ", the following server-specific path traversal techniques should be tested:\n\n" + candidateList,
                severity: "medium",
                confidence: "tentative",
                remediation: "Test each traversal candidate. If any returns unexpected content, the server may be vulnerable to path traversal. Ensure proper path normalization and input validation.",
                url: url
            });

            callbacks.printOutput("[NGINX/IIS Traversal] Generated " + traversalCandidates.length + " traversal candidates for " + path + detectedServer);
        }

        // Evict cache
        var keys = Object.keys(seenPaths);
        if (keys.length > 1000) {
            var removeCount = keys.length - 800;
            for (var r = 0; r < removeCount; r++) {
                delete seenPaths[keys[r]];
            }
        }

        return issues;
    }
});

callbacks.addContextMenuItem("Test Nginx / IIS Path Traversal", "scan");
callbacks.addContextMenuItem("Generate Server-Specific Payloads", "payloads");
callbacks.printOutput("[NGINX/IIS Traversal] Extension loaded — generating server-specific path traversal candidates");
