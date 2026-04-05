// Retire Scanner — Active + Passive vulnerable JS library detection
// Passive: Scans responses for known vulnerable JavaScript library versions.
// Active: Fetches a URL, extracts script sources, and checks each for vulnerable versions.

registerExtenderCallbacks({
    extensionName: "Retire Scanner",
    extensionDescription: "Detects vulnerable JavaScript libraries in HTTP responses via passive and active scanning",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var vulnerableLibs = [
    {
        name: "jQuery",
        patterns: [
            /jquery[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /jquery\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /jQuery\s+v(\d+\.\d+\.\d+)/i,
            /jquery-(\d+\.\d+\.\d+)\.min\.js/i
        ],
        maxSafe: [3, 5, 0],
        severity: "medium",
        detail: "jQuery versions before 3.5.0 are vulnerable to XSS via jQuery.htmlPrefilter (CVE-2020-11022, CVE-2020-11023)"
    },
    {
        name: "AngularJS",
        patterns: [
            /angular[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /angular\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /AngularJS\s+v(\d+\.\d+\.\d+)/i,
            /angular-(\d+\.\d+\.\d+)\.min\.js/i
        ],
        maxSafe: [1, 8, 0],
        severity: "high",
        detail: "AngularJS versions before 1.8.0 are vulnerable to prototype pollution and XSS via template injection"
    },
    {
        name: "Bootstrap",
        patterns: [
            /bootstrap[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /bootstrap\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Bootstrap\s+v(\d+\.\d+\.\d+)/i,
            /bootstrap-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 3, 1],
        severity: "medium",
        detail: "Bootstrap versions before 4.3.1 are vulnerable to XSS via data-template, data-content, and data-title (CVE-2019-8331)"
    },
    {
        name: "Lodash",
        patterns: [
            /lodash[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /lodash\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Lodash\s+v(\d+\.\d+\.\d+)/i,
            /lodash-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 17, 21],
        severity: "high",
        detail: "Lodash versions before 4.17.21 are vulnerable to prototype pollution (CVE-2021-23337, CVE-2020-28500)"
    },
    {
        name: "Moment.js",
        patterns: [
            /moment[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /moment\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Moment\.js\s+(\d+\.\d+\.\d+)/i,
            /moment-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: null,
        severity: "low",
        detail: "Moment.js is deprecated and has known ReDoS vulnerabilities (CVE-2022-31129). Migrate to alternatives like dayjs or date-fns"
    },
    {
        name: "React",
        patterns: [
            /react[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /react\.production\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /React\s+v(\d+\.\d+\.\d+)/i,
            /react-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [16, 14, 0],
        severity: "medium",
        detail: "React versions before 16.14.0 are vulnerable to XSS in certain SSR configurations (CVE-2020-14326)"
    }
];

function parseVersion(versionStr) {
    var parts = versionStr.split(".");
    var result = [];
    for (var i = 0; i < parts.length; i++) {
        result.push(parseInt(parts[i], 10) || 0);
    }
    return result;
}

function isVulnerable(version, maxSafe) {
    if (maxSafe === null) return true;
    for (var i = 0; i < 3; i++) {
        var v = version[i] || 0;
        var s = maxSafe[i] || 0;
        if (v < s) return true;
        if (v > s) return false;
    }
    return false;
}

function scanBody(body, url) {
    var findings = [];
    for (var i = 0; i < vulnerableLibs.length; i++) {
        var lib = vulnerableLibs[i];
        for (var p = 0; p < lib.patterns.length; p++) {
            lib.patterns[p].lastIndex = 0;
            var match = lib.patterns[p].exec(body);
            if (match && match[1]) {
                var version = parseVersion(match[1]);
                if (isVulnerable(version, lib.maxSafe)) {
                    findings.push({
                        name: "Vulnerable Library: " + lib.name + " " + match[1],
                        detail: lib.detail + " (detected version: " + match[1] + " at " + url + ")",
                        severity: lib.severity,
                        confidence: "tentative",
                        remediation: "Upgrade " + lib.name + " to the latest stable version",
                        url: url
                    });
                    break;
                }
            }
        }
    }
    return findings;
}

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];

        var contentType = "";
        if (resp.headers) {
            var keys = Object.keys(resp.headers);
            for (var i = 0; i < keys.length; i++) {
                if (keys[i].toLowerCase() === "content-type") {
                    contentType = resp.headers[keys[i]].toLowerCase();
                    break;
                }
            }
        }

        var isJS = contentType.indexOf("javascript") !== -1;
        var hasScript = resp.body.indexOf("<script") !== -1;

        if (!isJS && !hasScript) return [];

        var issues = scanBody(resp.body, req.url || "");
        for (var j = 0; j < issues.length; j++) {
            callbacks.printOutput("[Retire Scanner] " + issues[j].name + " at " + issues[j].url);
        }
        return issues;
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Scan for Vulnerable JS Libraries", "scan-vuln-js");
callbacks.registerContextMenuHandler("scan-vuln-js", function(targetURL, requestData) {
    callbacks.printOutput("[Retire Scanner] Fetching " + targetURL + " to scan for vulnerable JS libraries...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Retire Scanner] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[Retire Scanner] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var allFindings = [];

    // Scan the main page body first
    var mainFindings = scanBody(body, targetURL);
    for (var mf = 0; mf < mainFindings.length; mf++) {
        allFindings.push(mainFindings[mf]);
    }

    // Extract all <script src="..."> URLs and fetch each
    var scriptSrcPattern = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
    var scriptMatch;
    var scriptUrls = [];
    var seen = {};

    while ((scriptMatch = scriptSrcPattern.exec(body)) !== null && scriptUrls.length < 30) {
        var src = scriptMatch[1];
        if (!src || src.indexOf("data:") === 0) continue;

        // Resolve relative URLs
        if (src.indexOf("//") === 0) {
            src = "https:" + src;
        } else if (src.indexOf("/") === 0) {
            var baseMatch = /^(https?:\/\/[^\/]+)/i.exec(targetURL);
            if (baseMatch) {
                src = baseMatch[1] + src;
            }
        } else if (src.indexOf("http") !== 0) {
            var dirMatch = /^(https?:\/\/[^?#]*\/)/i.exec(targetURL);
            if (dirMatch) {
                src = dirMatch[1] + src;
            }
        }

        if (!seen[src]) {
            seen[src] = true;
            scriptUrls.push(src);
        }
    }

    callbacks.printOutput("[Retire Scanner] Found " + scriptUrls.length + " external script(s) to check");

    for (var si = 0; si < scriptUrls.length; si++) {
        var scriptResp = helpers.makeHttpRequest("GET", scriptUrls[si], null, null);
        if (scriptResp && scriptResp.body) {
            var scriptFindings = scanBody(scriptResp.body, scriptUrls[si]);
            for (var sf = 0; sf < scriptFindings.length; sf++) {
                allFindings.push(scriptFindings[sf]);
            }
        }
    }

    if (allFindings.length === 0) {
        callbacks.printOutput("[Retire Scanner] No vulnerable JS libraries detected at " + targetURL);
        return;
    }

    callbacks.printOutput("[Retire Scanner] === " + allFindings.length + " Vulnerable Library Finding(s) ===");
    for (var f = 0; f < allFindings.length; f++) {
        callbacks.printOutput("[Retire Scanner]   " + allFindings[f].name);
        callbacks.printOutput("[Retire Scanner]     " + allFindings[f].detail);
        helpers.createIssue(
            allFindings[f].name,
            allFindings[f].severity,
            allFindings[f].detail,
            allFindings[f].url
        );
    }
    callbacks.printOutput("[Retire Scanner] === End vulnerable library scan ===");
});

callbacks.printOutput("[Retire Scanner] Extension loaded — passive detection + 1 active context menu action");
