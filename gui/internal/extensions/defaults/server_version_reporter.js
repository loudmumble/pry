// Server Version Reporter — Server version information extraction
// Extracts version information from headers, response bodies, and error pages.

registerExtenderCallbacks({
    extensionName: "Server Version Reporter",
    extensionDescription: "Extracts server and technology version information from headers and response bodies for fingerprinting",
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

var versionHeaders = [
    { header: "Server", name: "Server", remediation: "Remove or genericize the Server header to prevent fingerprinting." },
    { header: "X-Powered-By", name: "X-Powered-By", remediation: "Remove the X-Powered-By header in production configuration." },
    { header: "X-AspNet-Version", name: "ASP.NET Version", remediation: "Disable ASP.NET version header via web.config: <httpRuntime enableVersionHeader='false'/>." },
    { header: "X-AspNetMvc-Version", name: "ASP.NET MVC Version", remediation: "Remove via MvcHandler.DisableMvcResponseHeader = true in Application_Start." },
    { header: "X-Runtime", name: "Runtime", remediation: "Disable X-Runtime header to prevent information disclosure." },
    { header: "X-Version", name: "Application Version", remediation: "Remove custom version headers in production." },
    { header: "X-Generator", name: "Generator", remediation: "Remove generator headers to prevent technology fingerprinting." },
    { header: "X-Drupal-Cache", name: "Drupal", remediation: "Disable Drupal cache headers in production." },
    { header: "X-Varnish", name: "Varnish Cache", remediation: "Remove Varnish identification headers." },
    { header: "X-Litespeed-Cache", name: "LiteSpeed Cache", remediation: "Configure LiteSpeed to suppress version headers." }
];

var bodyVersionPatterns = [
    {
        name: "WordPress Version",
        pattern: /content="WordPress\s+([\d.]+)"/i,
        remediation: "Remove WordPress version from meta generator tag and RSS feeds."
    },
    {
        name: "WordPress Version (feed)",
        pattern: /generator>https?:\/\/wordpress\.org\/\?v=([\d.]+)</i,
        remediation: "Remove version from WordPress RSS feed generator."
    },
    {
        name: "jQuery Version",
        pattern: /jquery[\/\-\s]v?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Update jQuery to the latest version and consider removing version comments from production builds."
    },
    {
        name: "jQuery UI Version",
        pattern: /jquery[\-\s]ui[\/\-\s]v?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Update jQuery UI to the latest version."
    },
    {
        name: "PHP Version (error)",
        pattern: /PHP\s+([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Disable PHP version in error messages: expose_php = Off in php.ini."
    },
    {
        name: "Apache Version",
        pattern: /Apache\/([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Set ServerTokens Prod and ServerSignature Off in Apache config."
    },
    {
        name: "Nginx Version",
        pattern: /nginx\/([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Set server_tokens off in nginx.conf."
    },
    {
        name: "IIS Version",
        pattern: /Microsoft-IIS\/([\d]+\.[\d]+)/i,
        remediation: "Remove IIS version from Server header via URL Rewrite module or custom headers."
    },
    {
        name: "Joomla Version",
        pattern: /Joomla!\s+([\d]+\.[\d]+)/i,
        remediation: "Remove Joomla version meta tag from templates."
    },
    {
        name: "Drupal Version",
        pattern: /Drupal\s+([\d]+\.[\d]+)/i,
        remediation: "Remove CHANGELOG.txt and disable version disclosure."
    },
    {
        name: "React Version",
        pattern: /react(?:\.production)?\.min\.js.*?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Version disclosure is typically low risk for frontend frameworks."
    },
    {
        name: "Angular Version",
        pattern: /angular(?:\.min)?\.js.*?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Update Angular to the latest version."
    },
    {
        name: "Vue.js Version",
        pattern: /vue(?:\.min)?\.js.*?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Ensure Vue.js is current."
    },
    {
        name: "Bootstrap Version",
        pattern: /bootstrap(?:\.min)?\.(?:js|css).*?([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Update Bootstrap to the latest version."
    },
    {
        name: "Express Version",
        pattern: /X-Powered-By:\s*Express/i,
        remediation: "Disable X-Powered-By with app.disable('x-powered-by')."
    },
    {
        name: "ASP.NET Version (error)",
        pattern: /ASP\.NET Version:([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Disable version in custom error pages."
    },
    {
        name: "Tomcat Version",
        pattern: /Apache Tomcat\/([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Remove Tomcat version from error pages and Server header."
    },
    {
        name: "Spring Version",
        pattern: /Spring Framework\s+([\d]+\.[\d]+\.[\d]+)/i,
        remediation: "Remove Spring version disclosure from error pages."
    }
];

var reportedVersions = {};

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !req || !req.url) return [];

        var url = req.url;
        var host = req.host || "unknown";
        var issues = [];

        // Check version headers
        if (resp.headers) {
            for (var h = 0; h < versionHeaders.length; h++) {
                var headerVal = getHeader(resp.headers, versionHeaders[h].header);
                if (headerVal) {
                    var headerKey = host + ":" + versionHeaders[h].header;
                    if (!reportedVersions[headerKey]) {
                        reportedVersions[headerKey] = true;
                        issues.push({
                            name: "Server Version Disclosure: " + versionHeaders[h].name,
                            detail: versionHeaders[h].header + ": " + headerVal + " detected at " + url + ". " +
                                "Server version disclosure aids attackers in identifying known vulnerabilities.",
                            severity: "info",
                            confidence: "certain",
                            remediation: versionHeaders[h].remediation,
                            url: url
                        });
                    }
                }
            }
        }

        // Check response body for version patterns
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
                            detail: bodyVersionPatterns[b].name + " version " + version + " found in response body at " + url + ".",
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

callbacks.addContextMenuItem("Report Server Software Versions", "scan");
callbacks.addContextMenuItem("Check for Outdated Components", "test-versions");
callbacks.printOutput("[Server Version Reporter] Extension loaded — scanning " + versionHeaders.length + " headers and " + bodyVersionPatterns.length + " body patterns");
