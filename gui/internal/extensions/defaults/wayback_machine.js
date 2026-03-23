// Wayback Machine — Historical URL archive reference
// For each unique host, generates Wayback Machine URLs to check archived versions.

registerExtenderCallbacks({
    extensionName: "Wayback Machine",
    extensionDescription: "Generates Wayback Machine archive URLs for discovered hosts to check historical content",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenHosts = {};
var seenPaths = {};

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

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var host = getHost(url);
        if (!host) return [];

        var issues = [];

        // Report once per unique host
        if (!seenHosts[host]) {
            seenHosts[host] = true;

            var baseUrl = getBaseUrl(url);
            var waybackUrl = "https://web.archive.org/web/*/" + baseUrl + "/*";
            var cdxApiUrl = "https://web.archive.org/cdx/search/cdx?url=" + host + "/*&output=text&fl=original&collapse=urlkey&limit=500";

            issues.push({
                name: "Wayback Machine: Check archived content for " + host,
                detail: "The host " + host + " should be checked against the Wayback Machine for archived content that may reveal:\n" +
                    "- Previously exposed admin panels or login pages\n" +
                    "- Old API endpoints no longer linked but still active\n" +
                    "- Configuration files or sensitive pages since removed\n" +
                    "- Technology stack changes over time\n\n" +
                    "Browse archives: " + waybackUrl + "\n" +
                    "CDX API (URL list): " + cdxApiUrl,
                severity: "info",
                confidence: "certain",
                remediation: "Review Wayback Machine archives for this host. Check if old endpoints are still accessible. Use the CDX API to enumerate all archived URLs.",
                url: url
            });

            callbacks.printOutput("[Wayback Machine] New host discovered: " + host + " — archive URL: " + waybackUrl);
        }

        // Also track interesting paths for deeper archive checks
        var path = getPath(url);
        if (path !== "/" && path !== "") {
            var interestingPaths = ["/admin", "/api", "/config", "/login", "/dashboard", "/internal", "/debug", "/test", "/staging", "/backup", "/old", "/dev"];
            for (var i = 0; i < interestingPaths.length; i++) {
                if (path.indexOf(interestingPaths[i]) === 0) {
                    var pathKey = host + path;
                    if (!seenPaths[pathKey]) {
                        seenPaths[pathKey] = true;
                        var archivePathUrl = "https://web.archive.org/web/*/" + getBaseUrl(url) + path + "*";

                        issues.push({
                            name: "Wayback Machine: Interesting path archived — " + path,
                            detail: "The path " + path + " on " + host + " matches a potentially sensitive path pattern. Check archived versions for historically exposed content.\n\nArchive URL: " + archivePathUrl,
                            severity: "info",
                            confidence: "tentative",
                            remediation: "Check the Wayback Machine for archived versions of " + path + " that may contain sensitive data or reveal functionality.",
                            url: url
                        });
                    }
                    break;
                }
            }
        }

        // Evict caches
        var hostKeys = Object.keys(seenHosts);
        if (hostKeys.length > 500) {
            var removeCount = hostKeys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenHosts[hostKeys[r]];
            }
        }
        var pathKeys = Object.keys(seenPaths);
        if (pathKeys.length > 1000) {
            var removeCount2 = pathKeys.length - 800;
            for (var r2 = 0; r2 < removeCount2; r2++) {
                delete seenPaths[pathKeys[r2]];
            }
        }

        return issues;
    }
});

callbacks.addContextMenuItem("Query Wayback Machine Archive", "scan");
callbacks.addContextMenuItem("Find Historical Endpoints", "archive-lookup");
callbacks.printOutput("[Wayback Machine] Extension loaded — generating archive URLs for discovered hosts");
