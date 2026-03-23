// Retire Scanner — Passive JS library vulnerability detection
// Scans HTTP responses for known vulnerable JavaScript library versions.

registerExtenderCallbacks({
    extensionName: "Retire Scanner",
    extensionDescription: "Passive detection of vulnerable JavaScript libraries in HTTP responses",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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
    if (maxSafe === null) {
        return true;
    }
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
        for (var i = 0; i < issues.length; i++) {
            callbacks.printOutput("[Retire Scanner] " + issues[i].name + " at " + issues[i].url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Scan for Vulnerable JS Libraries", "scan");
callbacks.printOutput("[Retire Scanner] Extension loaded — monitoring for vulnerable JS libraries");
