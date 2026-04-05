// Server Version Reporter — Server version information extraction and active detection
// Passive: Extracts version info from headers and response bodies.
// Active: Probes known version endpoints, checks Server/X-Powered-By/Via headers.

registerExtenderCallbacks({
    extensionName: "Server Version Reporter",
    extensionDescription: "Extracts server and technology version information and actively probes version endpoints",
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

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

var versionHeaders = [
    { header: "Server", name: "Server", remediation: "Remove or genericize the Server header." },
    { header: "X-Powered-By", name: "X-Powered-By", remediation: "Remove the X-Powered-By header in production." },
    { header: "X-AspNet-Version", name: "ASP.NET Version", remediation: "Disable via web.config: <httpRuntime enableVersionHeader='false'/>." },
    { header: "X-AspNetMvc-Version", name: "ASP.NET MVC Version", remediation: "Remove via MvcHandler.DisableMvcResponseHeader = true." },
    { header: "X-Runtime", name: "Runtime", remediation: "Disable X-Runtime header." },
    { header: "X-Version", name: "Application Version", remediation: "Remove custom version headers in production." },
    { header: "X-Generator", name: "Generator", remediation: "Remove generator headers." },
    { header: "X-Drupal-Cache", name: "Drupal", remediation: "Disable Drupal cache headers." },
    { header: "X-Varnish", name: "Varnish Cache", remediation: "Remove Varnish identification headers." },
    { header: "X-Litespeed-Cache", name: "LiteSpeed Cache", remediation: "Suppress LiteSpeed version headers." },
    { header: "Via", name: "Via (Proxy)", remediation: "Remove or anonymize Via headers to prevent proxy fingerprinting." }
];

var bodyVersionPatterns = [
    { name: "WordPress", pattern: /content="WordPress\s+([\d.]+)"/i, remediation: "Remove WordPress version from meta generator tag." },
    { name: "WordPress (feed)", pattern: /generator>https?:\/\/wordpress\.org\/\?v=([\d.]+)</i, remediation: "Remove version from WordPress RSS feed." },
    { name: "jQuery", pattern: /jquery[\/\-\s]v?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Update jQuery and remove version comments." },
    { name: "jQuery UI", pattern: /jquery[\-\s]ui[\/\-\s]v?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Update jQuery UI." },
    { name: "PHP (error)", pattern: /PHP\s+([\d]+\.[\d]+\.[\d]+)/i, remediation: "Set expose_php = Off in php.ini." },
    { name: "Apache", pattern: /Apache\/([\d]+\.[\d]+\.[\d]+)/i, remediation: "Set ServerTokens Prod and ServerSignature Off." },
    { name: "Nginx", pattern: /nginx\/([\d]+\.[\d]+\.[\d]+)/i, remediation: "Set server_tokens off in nginx.conf." },
    { name: "IIS", pattern: /Microsoft-IIS\/([\d]+\.[\d]+)/i, remediation: "Remove IIS version via URL Rewrite module." },
    { name: "Joomla", pattern: /Joomla!\s+([\d]+\.[\d]+)/i, remediation: "Remove Joomla version meta tag." },
    { name: "Drupal", pattern: /Drupal\s+([\d]+\.[\d]+)/i, remediation: "Remove CHANGELOG.txt and disable version disclosure." },
    { name: "React", pattern: /react(?:\.production)?\.min\.js.*?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Low risk for frontend frameworks." },
    { name: "Angular", pattern: /angular(?:\.min)?\.js.*?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Update Angular." },
    { name: "Vue.js", pattern: /vue(?:\.min)?\.js.*?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Ensure Vue.js is current." },
    { name: "Bootstrap", pattern: /bootstrap(?:\.min)?\.(?:js|css).*?([\d]+\.[\d]+\.[\d]+)/i, remediation: "Update Bootstrap." },
    { name: "ASP.NET (error)", pattern: /ASP\.NET Version:([\d]+\.[\d]+\.[\d]+)/i, remediation: "Disable version in custom error pages." },
    { name: "Tomcat", pattern: /Apache Tomcat\/([\d]+\.[\d]+\.[\d]+)/i, remediation: "Remove Tomcat version from error pages." },
    { name: "Spring", pattern: /Spring Framework\s+([\d]+\.[\d]+\.[\d]+)/i, remediation: "Remove Spring version disclosure." }
];

var reportedVersions = {};

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !req || !req.url) return [];

        var url = req.url;
        var host = req.host || "unknown";
        var issues = [];

        if (resp.headers) {
            for (var h = 0; h < versionHeaders.length; h++) {
                var headerVal = getHeader(resp.headers, versionHeaders[h].header);
                if (headerVal) {
                    var headerKey = host + ":" + versionHeaders[h].header;
                    if (!reportedVersions[headerKey]) {
                        reportedVersions[headerKey] = true;
                        issues.push({
                            name: "Server Version Disclosure: " + versionHeaders[h].name,
                            detail: versionHeaders[h].header + ": " + headerVal + " at " + url + ". Server version disclosure aids attackers in identifying known vulnerabilities.",
                            severity: "info",
                            confidence: "certain",
                            remediation: versionHeaders[h].remediation,
                            url: url
                        });
                    }
                }
            }
        }

        if (resp.body && resp.body.length > 10) {
            for (var b = 0; b < bodyVersionPatterns.length; b++) {
                var match = bodyVersionPatterns[b].pattern.exec(resp.body);
                if (match) {
                    var version = match[1] || match[0];
                    var bodyKey = host + ":" + bodyVersionPatterns[b].name;
                    if (!reportedVersions[bodyKey]) {
                        reportedVersions[bodyKey] = true;
                        issues.push({
                            name: "Version Detected: " + bodyVersionPatterns[b].name + " " + version,
                            detail: bodyVersionPatterns[b].name + " " + version + " found at " + url + ".",
                            severity: "info",
                            confidence: "firm",
                            remediation: bodyVersionPatterns[b].remediation,
                            url: url
                        });
                    }
                }
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Server Version Reporter] Found " + issues.length + " version disclosure(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Detect Server Version", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[Server Version Reporter] === Detecting Server Versions at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var baseUrl = getBaseUrl(targetURL);
    var findings = [];

    // Send request to the target URL
    callbacks.printOutput("[Server Version Reporter] Fetching target URL...");
    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp || !resp.status) {
        callbacks.printOutput("[Server Version Reporter] Result: Could not reach target.");
        return null;
    }

    callbacks.printOutput("[Server Version Reporter] Response: HTTP " + resp.status);

    // Check version headers
    if (resp.headers) {
        for (var h = 0; h < versionHeaders.length; h++) {
            var headerVal = getHeader(resp.headers, versionHeaders[h].header);
            if (headerVal) {
                callbacks.printOutput("[Server Version Reporter] " + versionHeaders[h].header + ": " + headerVal);
                findings.push({ name: versionHeaders[h].name, value: headerVal, source: "header" });
            }
        }
    }

    // Check body for versions
    if (resp.body) {
        for (var b = 0; b < bodyVersionPatterns.length; b++) {
            var match = bodyVersionPatterns[b].pattern.exec(resp.body);
            if (match) {
                var version = match[1] || match[0];
                callbacks.printOutput("[Server Version Reporter] " + bodyVersionPatterns[b].name + ": " + version + " (in body)");
                findings.push({ name: bodyVersionPatterns[b].name, value: version, source: "body" });
            }
        }
    }

    // Probe known version endpoints
    var versionEndpoints = [
        { path: "/wp-login.php", tech: "WordPress" },
        { path: "/wp-json/wp/v2/", tech: "WordPress REST API" },
        { path: "/administrator/", tech: "Joomla" },
        { path: "/user/login", tech: "Drupal" },
        { path: "/server-status", tech: "Apache mod_status" },
        { path: "/server-info", tech: "Apache mod_info" },
        { path: "/nginx_status", tech: "Nginx stub_status" },
        { path: "/actuator/info", tech: "Spring Boot Actuator" },
        { path: "/actuator/health", tech: "Spring Boot Actuator" },
        { path: "/api/version", tech: "Generic API version" },
        { path: "/version", tech: "Generic version endpoint" },
        { path: "/info", tech: "Generic info endpoint" },
        { path: "/phpinfo.php", tech: "PHP Info" },
        { path: "/elmah.axd", tech: "ASP.NET ELMAH" },
        { path: "/trace.axd", tech: "ASP.NET Trace" },
        { path: "/robots.txt", tech: "Robots.txt (may reveal CMS)" }
    ];

    callbacks.printOutput("[Server Version Reporter] Probing " + versionEndpoints.length + " known version endpoints...");
    for (var v = 0; v < versionEndpoints.length; v++) {
        var ep = versionEndpoints[v];
        var probeUrl = baseUrl + ep.path;
        var probeResp = helpers.makeHttpRequest("GET", probeUrl, headers, "");

        if (probeResp && probeResp.status === 200 && probeResp.body && probeResp.body.length > 10) {
            callbacks.printOutput("[Server Version Reporter] FOUND: " + ep.tech + " at " + ep.path + " (HTTP 200, " + probeResp.body.length + " bytes)");
            findings.push({ name: ep.tech, value: ep.path + " (accessible)", source: "endpoint" });

            // Check for version info in the endpoint response body
            for (var bp = 0; bp < bodyVersionPatterns.length; bp++) {
                var epMatch = bodyVersionPatterns[bp].pattern.exec(probeResp.body);
                if (epMatch) {
                    callbacks.printOutput("[Server Version Reporter]   -> " + bodyVersionPatterns[bp].name + " " + (epMatch[1] || epMatch[0]));
                }
            }
        }
    }

    // Summary
    if (findings.length === 0) {
        callbacks.printOutput("[Server Version Reporter] Result: No server versions detected.");
    } else {
        callbacks.printOutput("\n[Server Version Reporter] Summary: " + findings.length + " version(s) detected:");
        for (var f = 0; f < findings.length; f++) {
            callbacks.printOutput("  " + findings[f].name + ": " + findings[f].value + " (" + findings[f].source + ")");
        }

        helpers.reportFinding(
            "Server Version Fingerprint (" + findings.length + " findings)",
            "info",
            "Technology stack detected at " + targetURL + ":\n" +
            findings.map(function(f) { return "- " + f.name + ": " + f.value; }).join("\n"),
            targetURL
        );
    }
    callbacks.printOutput("[Server Version Reporter] === Version detection complete ===\n");
    return null;
});

callbacks.printOutput("[Server Version Reporter] Extension loaded — scanning " + versionHeaders.length + " headers and " + bodyVersionPatterns.length + " body patterns");
