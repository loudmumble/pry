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

// ========== EXPANDED LIBRARY DATABASE ==========
// Additional vulnerable libraries for comprehensive detection

var extendedLibs = [
    {
        name: "Vue.js",
        patterns: [
            /vue[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /vue\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Vue\.js\s+v(\d+\.\d+\.\d+)/i,
            /vue-(\d+\.\d+\.\d+)\.min\.js/i,
            /vue@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [2, 5, 0],
        severity: "medium",
        cves: ["CVE-2024-6783"],
        remediation: "2.7.16+ or 3.x",
        detail: "Vue.js versions before 2.5.0 are vulnerable to prototype pollution and ReDoS. Vue 2.x before 2.7.16 has XSS via improper input sanitization (CVE-2024-6783). Migrate to Vue 3.x"
    },
    {
        name: "Angular",
        patterns: [
            /angular\/core[\/\s@.-]*v?(\d+\.\d+\.\d+)/i,
            /@angular\/core@(\d+\.\d+\.\d+)/i,
            /angular\.min\.js.*?(\d+\.\d+\.\d+)/i,
            /ng-version="(\d+\.\d+\.\d+)"/i
        ],
        maxSafe: [11, 0, 0],
        severity: "medium",
        cves: ["CVE-2021-4231", "CVE-2022-25869"],
        remediation: "11.0.0+",
        detail: "Angular versions before 11.0.0 have XSS via bypassSecurityTrust functions (CVE-2021-4231) and improper sanitization (CVE-2022-25869)"
    },
    {
        name: "Moment.js",
        patterns: [
            /moment[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /moment\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Moment\.js\s+(\d+\.\d+\.\d+)/i,
            /moment-(\d+\.\d+\.\d+)/i,
            /moment@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [2, 29, 4],
        severity: "medium",
        cves: ["CVE-2022-31129", "CVE-2022-24785"],
        remediation: "2.29.4+ (or migrate to dayjs/date-fns)",
        detail: "Moment.js before 2.29.4 has ReDoS via crafted date strings (CVE-2022-31129) and path traversal in locale (CVE-2022-24785). Project is deprecated — migrate to dayjs or date-fns"
    },
    {
        name: "Underscore.js",
        patterns: [
            /underscore[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /underscore\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Underscore\.js\s+(\d+\.\d+\.\d+)/i,
            /underscore-(\d+\.\d+\.\d+)/i,
            /underscore@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [1, 13, 6],
        severity: "high",
        cves: ["CVE-2021-23358"],
        remediation: "1.13.6+",
        detail: "Underscore.js before 1.13.6 is vulnerable to arbitrary code execution via the template function (CVE-2021-23358)"
    },
    {
        name: "D3.js",
        patterns: [
            /d3[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /d3\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /D3\.js\s+v(\d+\.\d+\.\d+)/i,
            /d3-(\d+\.\d+\.\d+)\.min\.js/i,
            /d3@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [6, 0, 0],
        severity: "medium",
        cves: ["CVE-2020-36048"],
        remediation: "6.0.0+",
        detail: "D3.js before 6.0.0 has prototype pollution via merge and layout functions (CVE-2020-36048). D3 5.x and earlier also lack proper HTML escaping in text rendering"
    },
    {
        name: "Three.js",
        patterns: [
            /three[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /three\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /THREE\.js\s+r?(\d+)/i,
            /three-(\d+\.\d+\.\d+)/i,
            /three@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [0, 125, 0],
        severity: "medium",
        cves: ["CVE-2022-0177"],
        remediation: "r125+",
        detail: "Three.js before r125 has ReDoS in font parsing and XSS via SVGLoader (CVE-2022-0177). Older versions also have prototype pollution in object merging"
    },
    {
        name: "Socket.io",
        patterns: [
            /socket\.io[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /socket\.io\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /socket\.io-client[\/\s@.-]*(\d+\.\d+\.\d+)/i,
            /socket\.io@(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [4, 5, 0],
        severity: "high",
        cves: ["CVE-2024-38355", "CVE-2022-21676"],
        remediation: "4.5.0+",
        detail: "Socket.io before 4.5.0 has resource exhaustion via malformed packets (CVE-2024-38355) and uncaught exception DoS (CVE-2022-21676). Earlier versions also vulnerable to XSS via namespace name"
    },
    {
        name: "Axios",
        patterns: [
            /axios[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /axios\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /axios@(\d+\.\d+\.\d+)/i,
            /axios-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [1, 6, 0],
        severity: "high",
        cves: ["CVE-2023-45857", "CVE-2024-39338"],
        remediation: "1.6.0+",
        detail: "Axios before 1.6.0 leaks confidential XSRF-TOKEN cookie via cross-site requests (CVE-2023-45857). Before 1.7.4 has SSRF via unexpected URL parsing (CVE-2024-39338)"
    },
    {
        name: "Chart.js",
        patterns: [
            /chart\.js[\/\s.-]*v?(\d+\.\d+\.\d+)/i,
            /chart\.min\.js\?v=(\d+\.\d+\.\d+)/i,
            /Chart\.js\s+v(\d+\.\d+\.\d+)/i,
            /chart\.js@(\d+\.\d+\.\d+)/i,
            /Chart-(\d+\.\d+\.\d+)/i
        ],
        maxSafe: [3, 0, 0],
        severity: "medium",
        cves: ["CVE-2020-36049"],
        remediation: "3.0.0+",
        detail: "Chart.js before 3.0.0 has prototype pollution via configuration merging (CVE-2020-36049) and XSS via tooltip callbacks with unsanitized user data"
    }
];

// Add extended libs to the main vulnerableLibs array
for (var el = 0; el < extendedLibs.length; el++) {
    // Check if already exists (avoid duplicating Moment.js which is in both)
    var alreadyExists = false;
    for (var vl = 0; vl < vulnerableLibs.length; vl++) {
        if (vulnerableLibs[vl].name === extendedLibs[el].name) {
            // Replace with the extended version that has CVE details
            vulnerableLibs[vl] = extendedLibs[el];
            alreadyExists = true;
            break;
        }
    }
    if (!alreadyExists) {
        vulnerableLibs.push(extendedLibs[el]);
    }
}

// Enhanced scanBody that includes CVE IDs and remediation version in output
var originalScanBody = scanBody;
scanBody = function(body, url) {
    var findings = [];
    for (var i = 0; i < vulnerableLibs.length; i++) {
        var lib = vulnerableLibs[i];
        for (var p = 0; p < lib.patterns.length; p++) {
            lib.patterns[p].lastIndex = 0;
            var match = lib.patterns[p].exec(body);
            if (match && match[1]) {
                var version = parseVersion(match[1]);
                if (isVulnerable(version, lib.maxSafe)) {
                    var detailStr = lib.detail + " (detected version: " + match[1] + " at " + url + ")";
                    if (lib.cves && lib.cves.length > 0) {
                        detailStr = detailStr + "\nCVEs: " + lib.cves.join(", ");
                    }
                    if (lib.remediation) {
                        detailStr = detailStr + "\nRemediation: Upgrade to " + lib.remediation;
                    }
                    findings.push({
                        name: "Vulnerable Library: " + lib.name + " " + match[1],
                        detail: detailStr,
                        severity: lib.severity,
                        confidence: "tentative",
                        remediation: lib.remediation
                            ? "Upgrade " + lib.name + " to " + lib.remediation
                            : "Upgrade " + lib.name + " to the latest stable version",
                        url: url
                    });
                    break;
                }
            }
        }
    }
    return findings;
};

// --- "Deep Scan JS Dependencies" context menu handler ---
// Scans script contents for npm package patterns and CDN versioned paths

callbacks.addContextMenuItem("Deep Scan JS Dependencies", "deep-scan-js");
callbacks.registerContextMenuHandler("deep-scan-js", function(targetURL, requestData) {
    callbacks.printOutput("\n[Retire Scanner] === Deep Scanning JS Dependencies at " + targetURL + " ===");

    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Retire Scanner] No response from " + targetURL);
        return;
    }

    var body = resp.body;
    var allFindings = [];

    // Scan main page
    var mainFindings = scanBody(body, targetURL);
    for (var mf = 0; mf < mainFindings.length; mf++) {
        allFindings.push(mainFindings[mf]);
    }

    // Also look for CDN patterns: unpkg.com, cdn.jsdelivr.net, cdnjs.cloudflare.com
    var cdnPattern = /(?:unpkg\.com|cdn\.jsdelivr\.net\/npm|cdnjs\.cloudflare\.com\/ajax\/libs)\/([a-zA-Z0-9._-]+)[@\/](\d+\.\d+\.\d+)/gi;
    var cdnMatch;
    var cdnFindings = [];
    while ((cdnMatch = cdnPattern.exec(body)) !== null) {
        var pkgName = cdnMatch[1];
        var pkgVersion = cdnMatch[2];
        var pkgVersionParsed = parseVersion(pkgVersion);

        // Check against our known vulnerable libs (case-insensitive name match)
        for (var vl2 = 0; vl2 < vulnerableLibs.length; vl2++) {
            var lib2 = vulnerableLibs[vl2];
            if (pkgName.toLowerCase().indexOf(lib2.name.toLowerCase().replace(/\.js$/, "").replace(/ /g, "")) !== -1 ||
                lib2.name.toLowerCase().replace(/\.js$/, "").replace(/ /g, "").indexOf(pkgName.toLowerCase()) !== -1) {
                if (isVulnerable(pkgVersionParsed, lib2.maxSafe)) {
                    var cdnDetail = "CDN-hosted " + lib2.name + " " + pkgVersion + " detected at " + targetURL;
                    if (lib2.cves && lib2.cves.length > 0) {
                        cdnDetail = cdnDetail + "\nCVEs: " + lib2.cves.join(", ");
                    }
                    if (lib2.remediation) {
                        cdnDetail = cdnDetail + "\nRemediation: Upgrade to " + lib2.remediation;
                    }
                    cdnFindings.push({
                        name: "Vulnerable CDN Library: " + lib2.name + " " + pkgVersion,
                        detail: cdnDetail,
                        severity: lib2.severity,
                        confidence: "tentative",
                        remediation: lib2.remediation
                            ? "Upgrade " + lib2.name + " to " + lib2.remediation
                            : "Upgrade " + lib2.name + " to the latest stable version",
                        url: targetURL
                    });
                    break;
                }
            }
        }
    }

    // Deduplicate CDN findings against allFindings
    for (var cf = 0; cf < cdnFindings.length; cf++) {
        var isDup = false;
        for (var af = 0; af < allFindings.length; af++) {
            if (allFindings[af].name.indexOf(cdnFindings[cf].name.split(" ")[3]) !== -1) {
                isDup = true;
                break;
            }
        }
        if (!isDup) {
            allFindings.push(cdnFindings[cf]);
        }
    }

    // Extract inline script blocks and scan them
    var inlineScriptPattern = /<script[^>]*>([\s\S]*?)<\/script>/gi;
    var inlineMatch;
    var inlineCount = 0;
    while ((inlineMatch = inlineScriptPattern.exec(body)) !== null && inlineCount < 50) {
        if (inlineMatch[1] && inlineMatch[1].length > 20) {
            var inlineFindings = scanBody(inlineMatch[1], targetURL + " (inline script #" + (inlineCount + 1) + ")");
            for (var inf = 0; inf < inlineFindings.length; inf++) {
                allFindings.push(inlineFindings[inf]);
            }
            inlineCount++;
        }
    }

    if (allFindings.length === 0) {
        callbacks.printOutput("[Retire Scanner] No vulnerable JS libraries detected at " + targetURL);
        return;
    }

    callbacks.printOutput("[Retire Scanner] === " + allFindings.length + " Vulnerable Library Finding(s) ===");
    for (var f = 0; f < allFindings.length; f++) {
        callbacks.printOutput("[Retire Scanner]   " + allFindings[f].name);
        callbacks.printOutput("[Retire Scanner]     " + allFindings[f].detail.split("\n")[0]);
        if (allFindings[f].detail.indexOf("CVEs:") !== -1) {
            var cveLineIdx = allFindings[f].detail.indexOf("CVEs:");
            var cveLineEnd = allFindings[f].detail.indexOf("\n", cveLineIdx);
            if (cveLineEnd === -1) cveLineEnd = allFindings[f].detail.length;
            callbacks.printOutput("[Retire Scanner]     " + allFindings[f].detail.substring(cveLineIdx, cveLineEnd));
        }
        helpers.createIssue(
            allFindings[f].name,
            allFindings[f].severity,
            allFindings[f].detail,
            allFindings[f].url
        );
    }
    callbacks.printOutput("[Retire Scanner] === End deep dependency scan ===\n");
});

callbacks.printOutput("[Retire Scanner] Extension loaded — passive detection + 2 active context menu actions, tracking " + vulnerableLibs.length + " libraries");
