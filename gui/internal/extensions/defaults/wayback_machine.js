// Wayback Machine — Active + Passive historical URL discovery
// Passive: Logs new hosts and interesting paths for archive checking.
// Active: Queries the Wayback Machine CDX API for historical URLs.

registerExtenderCallbacks({
    extensionName: "Wayback Machine",
    extensionDescription: "Queries the Wayback Machine for historical URLs and archived endpoints of target domains",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var host = getHost(url);
        if (!host) return [];

        var issues = [];

        if (!seenHosts[host]) {
            seenHosts[host] = true;

            var baseUrl = getBaseUrl(url);
            var waybackUrl = "https://web.archive.org/web/*/" + baseUrl + "/*";

            issues.push({
                name: "Wayback Machine: Check archived content for " + host,
                detail: "The host " + host + " should be checked against the Wayback Machine for archived content.\nBrowse archives: " + waybackUrl,
                severity: "info",
                confidence: "certain",
                remediation: "Review Wayback Machine archives for this host.",
                url: url
            });

            callbacks.printOutput("[Wayback Machine] New host discovered: " + host);
        }

        var path = getPath(url);
        if (path !== "/" && path !== "") {
            var interestingPaths = ["/admin", "/api", "/config", "/login", "/dashboard", "/internal", "/debug", "/test", "/staging", "/backup", "/old", "/dev"];
            for (var i = 0; i < interestingPaths.length; i++) {
                if (path.indexOf(interestingPaths[i]) === 0) {
                    var pathKey = host + path;
                    if (!seenPaths[pathKey]) {
                        seenPaths[pathKey] = true;
                        issues.push({
                            name: "Wayback Machine: Interesting path — " + path,
                            detail: "The path " + path + " on " + host + " matches a potentially sensitive path pattern.",
                            severity: "info",
                            confidence: "tentative",
                            remediation: "Check the Wayback Machine for archived versions of " + path,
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

// --- Active context menu handlers ---

callbacks.addContextMenuItem("Search Wayback Machine", "search-wayback");
callbacks.registerContextMenuHandler("search-wayback", function(targetURL, requestData) {
    var host = getHost(targetURL);
    if (!host) {
        callbacks.printOutput("[Wayback Machine] Invalid URL: " + targetURL);
        return;
    }

    callbacks.printOutput("[Wayback Machine] Querying Wayback CDX API for " + host + "...");

    var cdxUrl = "https://web.archive.org/cdx/search/cdx?url=" + host + "/*&output=text&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=500";
    var resp = helpers.makeHttpRequest("GET", cdxUrl, null, null);

    if (!resp || !resp.body) {
        callbacks.printOutput("[Wayback Machine] No response from CDX API");
        return;
    }

    if (resp.status !== 200) {
        callbacks.printOutput("[Wayback Machine] CDX API returned status " + resp.status);
        return;
    }

    var lines = resp.body.split("\n");
    var urls = [];
    var urlSet = {};

    for (var i = 0; i < lines.length; i++) {
        var line = lines[i].trim();
        if (!line) continue;
        var parts = line.split(" ");
        if (parts.length >= 1) {
            var archiveUrl = parts[0];
            if (!urlSet[archiveUrl]) {
                urlSet[archiveUrl] = true;
                var entry = {
                    url: archiveUrl,
                    timestamp: parts.length > 1 ? parts[1] : "",
                    status: parts.length > 2 ? parts[2] : "",
                    mime: parts.length > 3 ? parts[3] : ""
                };
                urls.push(entry);
            }
        }
    }

    if (urls.length === 0) {
        callbacks.printOutput("[Wayback Machine] No archived URLs found for " + host);
        return;
    }

    callbacks.printOutput("[Wayback Machine] === " + urls.length + " Archived URLs for " + host + " ===");

    // Categorize by interesting patterns
    var apiUrls = [];
    var adminUrls = [];
    var configUrls = [];
    var otherUrls = [];

    for (var u = 0; u < urls.length; u++) {
        var urlLower = urls[u].url.toLowerCase();
        if (urlLower.indexOf("/api") !== -1 || urlLower.indexOf("/rest") !== -1 || urlLower.indexOf("/graphql") !== -1) {
            apiUrls.push(urls[u]);
        } else if (urlLower.indexOf("/admin") !== -1 || urlLower.indexOf("/login") !== -1 || urlLower.indexOf("/dashboard") !== -1) {
            adminUrls.push(urls[u]);
        } else if (urlLower.indexOf("/config") !== -1 || urlLower.indexOf(".env") !== -1 || urlLower.indexOf(".bak") !== -1 ||
                   urlLower.indexOf(".sql") !== -1 || urlLower.indexOf("/debug") !== -1 || urlLower.indexOf(".old") !== -1) {
            configUrls.push(urls[u]);
        } else {
            otherUrls.push(urls[u]);
        }
    }

    if (apiUrls.length > 0) {
        callbacks.printOutput("[Wayback Machine] -- API/REST Endpoints (" + apiUrls.length + ") --");
        for (var ai = 0; ai < apiUrls.length && ai < 20; ai++) {
            callbacks.printOutput("[Wayback Machine]   " + apiUrls[ai].url);
        }
        if (apiUrls.length > 20) callbacks.printOutput("[Wayback Machine]   ... and " + (apiUrls.length - 20) + " more");
    }

    if (adminUrls.length > 0) {
        callbacks.printOutput("[Wayback Machine] -- Admin/Login URLs (" + adminUrls.length + ") --");
        for (var ad = 0; ad < adminUrls.length && ad < 20; ad++) {
            callbacks.printOutput("[Wayback Machine]   " + adminUrls[ad].url);
        }
    }

    if (configUrls.length > 0) {
        callbacks.printOutput("[Wayback Machine] -- Config/Sensitive Files (" + configUrls.length + ") --");
        for (var cf = 0; cf < configUrls.length && cf < 20; cf++) {
            callbacks.printOutput("[Wayback Machine]   " + configUrls[cf].url);
        }
        helpers.createIssue(
            "Wayback: Sensitive Files Archived for " + host,
            "medium",
            "Found " + configUrls.length + " potentially sensitive archived URLs for " + host + ": " + configUrls.slice(0, 5).map(function(e) { return e.url; }).join(", "),
            targetURL
        );
    }

    callbacks.printOutput("[Wayback Machine] -- Other URLs: " + otherUrls.length + " --");
    callbacks.printOutput("[Wayback Machine] === Total: " + urls.length + " unique archived URLs ===");
});

callbacks.addContextMenuItem("Find Archived Endpoints", "find-archived");
callbacks.registerContextMenuHandler("find-archived", function(targetURL, requestData) {
    var host = getHost(targetURL);
    if (!host) {
        callbacks.printOutput("[Wayback Machine] Invalid URL: " + targetURL);
        return;
    }

    callbacks.printOutput("[Wayback Machine] Querying Wayback CDX API for archived endpoints of " + host + "...");

    // Get archived URLs
    var cdxUrl = "https://web.archive.org/cdx/search/cdx?url=" + host + "/*&output=text&fl=original&collapse=urlkey&limit=1000";
    var resp = helpers.makeHttpRequest("GET", cdxUrl, null, null);

    if (!resp || !resp.body || resp.status !== 200) {
        callbacks.printOutput("[Wayback Machine] CDX API query failed");
        return;
    }

    var lines = resp.body.split("\n");
    var archivedPaths = {};
    for (var i = 0; i < lines.length; i++) {
        var line = lines[i].trim();
        if (!line) continue;
        // Extract just the path portion
        var pathMatch = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(line);
        if (pathMatch) {
            var path = pathMatch[1];
            if (path && path !== "/") {
                archivedPaths[path] = true;
            }
        }
    }

    var archivedPathList = Object.keys(archivedPaths);
    if (archivedPathList.length === 0) {
        callbacks.printOutput("[Wayback Machine] No archived endpoints found for " + host);
        return;
    }

    // Now fetch the current site to compare
    callbacks.printOutput("[Wayback Machine] Fetching current site to compare...");
    var currentResp = helpers.makeHttpRequest("GET", "https://" + host + "/", null, null);
    var currentPaths = {};
    if (currentResp && currentResp.body) {
        // Extract paths from current page
        var linkPattern = /(?:href|src|action)\s*=\s*["']([^"']+)["']/gi;
        var linkMatch;
        while ((linkMatch = linkPattern.exec(currentResp.body)) !== null) {
            var currentPathMatch = /^(?:https?:\/\/[^\/]+)?(\/[^?#]*)/i.exec(linkMatch[1]);
            if (currentPathMatch) {
                currentPaths[currentPathMatch[1]] = true;
            }
        }
    }

    // Find paths that exist in archive but not in current crawl
    var missingFromCurrent = [];
    for (var ap = 0; ap < archivedPathList.length; ap++) {
        if (!currentPaths[archivedPathList[ap]]) {
            missingFromCurrent.push(archivedPathList[ap]);
        }
    }

    callbacks.printOutput("[Wayback Machine] === Archived Endpoint Analysis for " + host + " ===");
    callbacks.printOutput("[Wayback Machine] Total archived paths: " + archivedPathList.length);
    callbacks.printOutput("[Wayback Machine] Paths found in current page: " + Object.keys(currentPaths).length);
    callbacks.printOutput("[Wayback Machine] Paths NOT in current page: " + missingFromCurrent.length);

    if (missingFromCurrent.length > 0) {
        callbacks.printOutput("[Wayback Machine] -- Potentially Hidden/Removed Endpoints --");
        var limit = Math.min(missingFromCurrent.length, 50);
        for (var mp = 0; mp < limit; mp++) {
            callbacks.printOutput("[Wayback Machine]   " + missingFromCurrent[mp]);
        }
        if (missingFromCurrent.length > 50) {
            callbacks.printOutput("[Wayback Machine]   ... and " + (missingFromCurrent.length - 50) + " more");
        }
    }

    callbacks.printOutput("[Wayback Machine] === End archived endpoint analysis ===");
});

callbacks.printOutput("[Wayback Machine] Extension loaded — passive host tracking + 2 active context menu actions");
