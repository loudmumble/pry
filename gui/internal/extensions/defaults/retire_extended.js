// Retire Extended — Active + Passive extended vulnerable JavaScript library detection
// Passive: Checks for additional vulnerable library versions beyond the basic 6.
// Active: Shares the "Scan for Vulnerable JS Libraries" handler with retire_scanner.js pattern.

registerExtenderCallbacks({
    extensionName: "Retire Extended",
    extensionDescription: "Extended detection of vulnerable JavaScript libraries including Vue.js, Ember, Backbone, Handlebars, D3, Socket.io, Axios, and more",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var vulnerableLibs = [
    {
        name: "Vue.js",
        patterns: [
            /vue[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /vue\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Vue\.js\s+v(\d+\.\d+\.\d+)/i,
            /vue@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [2, 7, 14],
        severity: "medium",
        detail: "Vue.js versions before 2.7.14 have potential XSS vulnerabilities in template compilation (CVE-2024-6783)"
    },
    {
        name: "Next.js",
        patterns: [
            /next[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /__NEXT_DATA__.*?"buildId"/i,
            /next@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [13, 5, 1],
        severity: "high",
        detail: "Next.js versions before 13.5.1 are vulnerable to SSRF and path traversal attacks (CVE-2024-34350, CVE-2024-34351)"
    },
    {
        name: "Ember.js",
        patterns: [
            /ember[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Ember\s+:\s+(\d+\.\d+\.\d+)/i,
            /ember\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /ember@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 12, 0],
        severity: "medium",
        detail: "Ember.js versions before 4.12.0 have prototype pollution and XSS vulnerabilities"
    },
    {
        name: "Backbone.js",
        patterns: [
            /backbone[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Backbone\.js\s+(\d+\.\d+\.\d+)/i,
            /backbone\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [1, 4, 0],
        severity: "low",
        detail: "Backbone.js versions before 1.4.0 have known issues with model attribute validation"
    },
    {
        name: "Underscore.js",
        patterns: [
            /underscore[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Underscore\.js\s+(\d+\.\d+\.\d+)/i,
            /underscore\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [1, 13, 6],
        severity: "medium",
        detail: "Underscore.js versions before 1.13.6 are vulnerable to template injection (CVE-2021-23358)"
    },
    {
        name: "Handlebars",
        patterns: [
            /handlebars[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Handlebars\s+v(\d+\.\d+\.\d+)/i,
            /handlebars\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 7, 7],
        severity: "high",
        detail: "Handlebars versions before 4.7.7 are vulnerable to prototype pollution and RCE (CVE-2021-23369, CVE-2021-23383)"
    },
    {
        name: "Three.js",
        patterns: [
            /three[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /three\.min\.js.*?r(\d+)/i,
            /THREE\.REVISION\s*=\s*['"](\d+)/i
        ],
        maxSafe: [0, 148, 0],
        severity: "low",
        detail: "Three.js older versions may have XSS vulnerabilities in SVG/HTML loading"
    },
    {
        name: "Chart.js",
        patterns: [
            /chart[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Chart\.js\s+v(\d+\.\d+\.\d+)/i,
            /chart\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 4, 0],
        severity: "low",
        detail: "Chart.js versions before 4.4.0 may have prototype pollution through configuration options"
    },
    {
        name: "D3.js",
        patterns: [
            /d3[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /d3\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /d3\.js\s+v(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [7, 8, 0],
        severity: "low",
        detail: "D3.js versions before 7.8.0 may have XSS through SVG injection in data-driven visualizations"
    },
    {
        name: "Socket.io Client",
        patterns: [
            /socket\.io[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /socket\.io\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /socket\.io-client@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 6, 2],
        severity: "medium",
        detail: "Socket.io client versions before 4.6.2 have resource exhaustion and websocket injection vulnerabilities"
    },
    {
        name: "Axios",
        patterns: [
            /axios[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /axios\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /axios@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [1, 6, 0],
        severity: "medium",
        detail: "Axios versions before 1.6.0 are vulnerable to SSRF via protocol re-evaluation (CVE-2023-45857)"
    },
    {
        name: "Prototype.js",
        patterns: [
            /prototype[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /Prototype JavaScript framework, version (\d+\.\d+\.\d+)/i,
            /prototype\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: null,
        severity: "medium",
        detail: "Prototype.js is unmaintained and has multiple known XSS and DOM manipulation vulnerabilities"
    },
    {
        name: "MooTools",
        patterns: [
            /mootools[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /MooTools.*?(\d+\.\d+\.\d+)/i,
            /mootools-core-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: null,
        severity: "medium",
        detail: "MooTools is unmaintained and modifies native prototypes, creating potential pollution vectors"
    },
    {
        name: "DOMPurify",
        patterns: [
            /dompurify[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /DOMPurify\s+(\d+\.\d+\.\d+)/i,
            /purify\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [3, 0, 6],
        severity: "high",
        detail: "DOMPurify versions before 3.0.6 have mXSS bypass vulnerabilities (CVE-2024-45801)"
    },
    {
        name: "Marked",
        patterns: [
            /marked[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /marked\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 0, 10],
        severity: "medium",
        detail: "Marked versions before 4.0.10 are vulnerable to ReDoS and XSS through crafted markdown (CVE-2022-21681)"
    },
    {
        name: "Highlight.js",
        patterns: [
            /highlight\.js[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /hljs.*?(\d+\.\d+\.\d+)/i,
            /highlight\.min\.js.*?(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [11, 6, 0],
        severity: "medium",
        detail: "Highlight.js versions before 11.6.0 have ReDoS vulnerabilities (CVE-2022-37616)"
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
        var isHTML = contentType.indexOf("html") !== -1;

        if (!isJS && !hasScript && !isHTML) return [];

        var issues = scanBody(resp.body, req.url || "");
        for (var j = 0; j < issues.length; j++) {
            callbacks.printOutput("[Retire Extended] " + issues[j].name + " at " + issues[j].url);
        }
        return issues;
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Scan for Vulnerable JS Libraries (Extended)", "scan-extended-js");
callbacks.registerContextMenuHandler("scan-extended-js", function(targetURL, requestData) {
    callbacks.printOutput("[Retire Extended] Fetching " + targetURL + " to scan for vulnerable JS libraries...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Retire Extended] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[Retire Extended] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var body = resp.body;
    var allFindings = [];

    // Scan the main page body
    var mainFindings = scanBody(body, targetURL);
    for (var mf = 0; mf < mainFindings.length; mf++) {
        allFindings.push(mainFindings[mf]);
    }

    // Extract and scan external scripts
    var scriptSrcPattern = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
    var scriptMatch;
    var scriptUrls = [];
    var seen = {};

    while ((scriptMatch = scriptSrcPattern.exec(body)) !== null && scriptUrls.length < 30) {
        var src = scriptMatch[1];
        if (!src || src.indexOf("data:") === 0) continue;

        if (src.indexOf("//") === 0) {
            src = "https:" + src;
        } else if (src.indexOf("/") === 0) {
            var baseMatch = /^(https?:\/\/[^\/]+)/i.exec(targetURL);
            if (baseMatch) src = baseMatch[1] + src;
        } else if (src.indexOf("http") !== 0) {
            var dirMatch = /^(https?:\/\/[^?#]*\/)/i.exec(targetURL);
            if (dirMatch) src = dirMatch[1] + src;
        }

        if (!seen[src]) {
            seen[src] = true;
            scriptUrls.push(src);
        }
    }

    callbacks.printOutput("[Retire Extended] Found " + scriptUrls.length + " external script(s) to check");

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
        callbacks.printOutput("[Retire Extended] No vulnerable JS libraries detected (checked " + vulnerableLibs.length + " libraries)");
        return;
    }

    callbacks.printOutput("[Retire Extended] === " + allFindings.length + " Vulnerable Library Finding(s) ===");
    for (var f = 0; f < allFindings.length; f++) {
        callbacks.printOutput("[Retire Extended]   " + allFindings[f].name);
        callbacks.printOutput("[Retire Extended]     " + allFindings[f].detail);
        helpers.createIssue(
            allFindings[f].name,
            allFindings[f].severity,
            allFindings[f].detail,
            allFindings[f].url
        );
    }
    callbacks.printOutput("[Retire Extended] === End extended library scan ===");
});

callbacks.printOutput("[Retire Extended] Extension loaded — passive detection of " + vulnerableLibs.length + " libraries + 1 active context menu action");
