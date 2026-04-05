// Backup Finder — Active backup file discovery
// Passive: Generates potential backup file paths for discovered URLs.
// Active: Probes for backup files and reports accessible ones.

registerExtenderCallbacks({
    extensionName: "Backup Finder",
    extensionDescription: "Actively discovers exposed backup files by probing common backup extensions and naming patterns",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var seenPaths = {};

var backupSuffixes = [
    ".bak",
    ".old",
    ".orig",
    ".copy",
    "~",
    ".save",
    ".swp",
    ".tmp",
    ".backup",
    ".1",
    ".2"
];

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

function splitFilename(path) {
    var lastSlash = path.lastIndexOf("/");
    var dir = path.substring(0, lastSlash + 1);
    var filename = path.substring(lastSlash + 1);

    if (!filename) return null;

    var lastDot = filename.lastIndexOf(".");
    var name, ext;
    if (lastDot > 0) {
        name = filename.substring(0, lastDot);
        ext = filename.substring(lastDot);
    } else {
        name = filename;
        ext = "";
    }

    return {
        dir: dir,
        filename: filename,
        name: name,
        ext: ext
    };
}

function generateBackupPaths(path) {
    var parts = splitFilename(path);
    if (!parts) return [];

    var backups = [];

    for (var i = 0; i < backupSuffixes.length; i++) {
        var suffix = backupSuffixes[i];
        backups.push(parts.dir + parts.filename + suffix);
    }

    if (parts.ext) {
        backups.push(parts.dir + parts.name + ".bak" + parts.ext);
        backups.push(parts.dir + parts.name + "_backup" + parts.ext);
        backups.push(parts.dir + parts.name + "_old" + parts.ext);
        backups.push(parts.dir + parts.name + "_copy" + parts.ext);
        backups.push(parts.dir + "." + parts.filename + ".swp");
        backups.push(parts.dir + "." + parts.filename + "~");
        backups.push(parts.dir + parts.name + parts.ext + ".dist");
        backups.push(parts.dir + parts.name + parts.ext + ".sample");
    }

    return backups;
}

// ========== PASSIVE DETECTION ==========

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var path = getPath(url);

        if (path === "/" || path === "") return [];

        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return [];

        var host = getHost(url);
        var pathKey = host + path;
        if (seenPaths[pathKey]) return [];
        seenPaths[pathKey] = true;

        var keys = Object.keys(seenPaths);
        if (keys.length > 1000) {
            var removeCount = keys.length - 800;
            for (var r = 0; r < removeCount; r++) {
                delete seenPaths[keys[r]];
            }
        }

        var backups = generateBackupPaths(path);
        if (backups.length === 0) return [];

        callbacks.printOutput("[Backup Finder] Identified " + backups.length + " backup candidates for " + path + " — use 'Find Backup Files' to probe them");

        return [{
            name: "Backup File Candidates for " + path,
            detail: "For the URL " + url + ", " + backups.length + " potential backup paths were identified. " +
                "Use the 'Find Backup Files' context menu action to actively probe for accessible backups.",
            severity: "info",
            confidence: "tentative",
            remediation: "Run active backup file discovery to check for exposed backup files.",
            url: url
        }];
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Find Backup Files", "find-backups");
callbacks.registerContextMenuHandler("find-backups", function(targetURL, requestData) {
    callbacks.printOutput("\n[Backup Finder] === Searching for Backup Files at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var path = getPath(targetURL);
    var baseUrl = getBaseUrl(targetURL);
    var findings = [];
    var foundFiles = [];

    if (!baseUrl) {
        callbacks.printOutput("[Backup Finder] ERROR: Could not determine base URL.");
        return null;
    }

    // Get baseline response to compare against
    callbacks.printOutput("[Backup Finder] Fetching baseline and 404 fingerprint...");
    var baseline = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    var baselineLen = baseline ? (baseline.body ? baseline.body.length : 0) : 0;

    // Get a 404 fingerprint by requesting a clearly non-existent file
    var notFoundUrl = baseUrl + "/pry_backup_test_" + Date.now() + ".nonexistent";
    var notFoundResp = helpers.makeHttpRequest("GET", notFoundUrl, originalHeaders, "");
    var notFoundStatus = notFoundResp ? notFoundResp.status : 404;
    var notFoundLen = notFoundResp ? (notFoundResp.body ? notFoundResp.body.length : 0) : 0;
    callbacks.printOutput("[Backup Finder] 404 fingerprint: HTTP " + notFoundStatus + " (" + notFoundLen + " bytes)");

    // Generate backup paths for the target file
    var backupPaths = generateBackupPaths(path);

    // Also add common site-wide backup paths
    var siteBackups = [
        "/backup.zip", "/backup.tar.gz", "/backup.sql",
        "/db.sql", "/database.sql", "/dump.sql",
        "/web.config.bak", "/.env", "/.env.backup",
        "/.env.old", "/.env.production", "/.env.local",
        "/config.php.bak", "/wp-config.php.bak",
        "/config.yml.bak", "/config.json.bak",
        "/.git/config", "/.git/HEAD",
        "/.svn/entries", "/.svn/wc.db",
        "/.DS_Store", "/Thumbs.db",
        "/robots.txt.bak", "/.htaccess.bak",
        "/sitemap.xml.bak"
    ];

    // Deduplicate
    var allPaths = backupPaths.slice();
    for (var s = 0; s < siteBackups.length; s++) {
        var found = false;
        for (var d = 0; d < allPaths.length; d++) {
            if (allPaths[d] === siteBackups[s]) { found = true; break; }
        }
        if (!found) allPaths.push(siteBackups[s]);
    }

    callbacks.printOutput("[Backup Finder] Probing " + allPaths.length + " backup file paths...");

    for (var i = 0; i < allPaths.length; i++) {
        var testUrl = baseUrl + allPaths[i];
        var resp = helpers.makeHttpRequest("GET", testUrl, originalHeaders, "");
        if (!resp) continue;

        var respLen = resp.body ? resp.body.length : 0;

        // A backup file is "found" if:
        // 1. Status is 200 (or 301/302 to a meaningful page)
        // 2. Body is not the same as the 404 page
        // 3. Body has meaningful content (> 50 bytes)
        if (resp.status === 200 && respLen > 50) {
            // Check it is not a soft-404 (same as the 404 fingerprint)
            var isSoft404 = Math.abs(respLen - notFoundLen) < Math.max(20, notFoundLen * 0.05);

            if (!isSoft404) {
                // Check Content-Type for interesting file types
                var ct = getHeader(resp.headers, "Content-Type") || "";
                var isInteresting = ct.indexOf("text") !== -1 ||
                    ct.indexOf("json") !== -1 ||
                    ct.indexOf("xml") !== -1 ||
                    ct.indexOf("sql") !== -1 ||
                    ct.indexOf("zip") !== -1 ||
                    ct.indexOf("gzip") !== -1 ||
                    ct.indexOf("tar") !== -1 ||
                    ct.indexOf("octet") !== -1 ||
                    ct.indexOf("application") !== -1;

                if (isInteresting || ct === "") {
                    callbacks.printOutput("[Backup Finder] FOUND: " + allPaths[i] + " => HTTP " + resp.status + " (" + respLen + " bytes, " + (ct || "no Content-Type") + ")");
                    foundFiles.push({
                        path: allPaths[i],
                        status: resp.status,
                        size: respLen,
                        contentType: ct
                    });
                }
            }
        }
    }

    // Report findings
    if (foundFiles.length > 0) {
        var fileDetails = [];
        for (var f = 0; f < foundFiles.length; f++) {
            fileDetails.push("  " + foundFiles[f].path + " — HTTP " + foundFiles[f].status +
                " (" + foundFiles[f].size + " bytes, " + (foundFiles[f].contentType || "unknown type") + ")");
        }

        var severity = "medium";
        // Elevate to high if sensitive files found
        for (var ff = 0; ff < foundFiles.length; ff++) {
            var fp = foundFiles[ff].path.toLowerCase();
            if (fp.indexOf(".env") !== -1 || fp.indexOf(".sql") !== -1 ||
                fp.indexOf(".git") !== -1 || fp.indexOf("config") !== -1 ||
                fp.indexOf("backup.zip") !== -1 || fp.indexOf("backup.tar") !== -1) {
                severity = "high";
                break;
            }
        }

        helpers.reportFinding(
            "Backup Files Found: " + foundFiles.length + " Accessible File(s)",
            severity,
            "The following backup/sensitive files were found accessible on " + getHost(targetURL) + ":\n\n" +
            fileDetails.join("\n") + "\n\n" +
            "These files may contain source code, database dumps, configuration secrets, or other sensitive information.",
            targetURL
        );
        findings.push({ name: "Backup files found", severity: severity, url: targetURL });

        callbacks.printOutput("[Backup Finder] RESULTS: " + foundFiles.length + " backup file(s) found!");
    } else {
        callbacks.printOutput("[Backup Finder] No accessible backup files found.");
    }

    callbacks.printOutput("[Backup Finder] === Backup file search complete: " + foundFiles.length + " file(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.printOutput("[Backup Finder] Extension loaded — passive backup path generation + active backup file discovery");
