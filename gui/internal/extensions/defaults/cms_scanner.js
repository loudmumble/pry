// CMS Scanner — Active + Passive CMS platform fingerprinting
// Passive: Detects CMS signatures in responses flowing through the proxy.
// Active: Probes for CMS-specific files and version information.

registerExtenderCallbacks({
    extensionName: "CMS Scanner",
    extensionDescription: "Fingerprints CMS platforms (WordPress, Drupal, Joomla, Magento, Shopify, Ghost) via passive and active detection",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var seenHosts = {};

var cmsSignatures = [
    {
        name: "WordPress",
        bodyPatterns: [
            "wp-content/", "wp-includes/", "wp-login.php", "/wp-json/",
            "wp-emoji-release.min.js", "/xmlrpc.php", "wp-admin", "/wp-cron.php"
        ],
        headerPatterns: [
            { header: "x-powered-by", value: "wordpress" },
            { header: "link", value: "wp-json" },
            { header: "x-pingback", value: "xmlrpc.php" }
        ],
        pathPatterns: ["/wp-content/", "/wp-includes/", "/wp-admin/", "/wp-login.php"],
        probeFiles: [
            { path: "/wp-login.php", expect: "wp-login" },
            { path: "/wp-json/", expect: "namespace" },
            { path: "/readme.html", expect: "WordPress" },
            { path: "/wp-includes/version.php", expect: "$wp_version" },
            { path: "/xmlrpc.php", expect: "XML-RPC server" },
            { path: "/wp-admin/install.php", expect: "WordPress" }
        ],
        versionFiles: [
            { path: "/readme.html", pattern: /Version\s+([\d.]+)/i },
            { path: "/wp-includes/version.php", pattern: /\$wp_version\s*=\s*'([\d.]+)'/i },
            { path: "/feed/", pattern: /<generator>.*?v=([\d.]+)<\/generator>/i }
        ]
    },
    {
        name: "Drupal",
        bodyPatterns: [
            "sites/default/files", "misc/drupal.js", "Drupal.settings",
            "drupal.js", "/core/misc/drupal.js", "data-drupal-"
        ],
        headerPatterns: [
            { header: "x-drupal-cache", value: "" },
            { header: "x-drupal-dynamic-cache", value: "" },
            { header: "x-generator", value: "drupal" }
        ],
        pathPatterns: ["/sites/default/files/", "/core/misc/drupal"],
        probeFiles: [
            { path: "/CHANGELOG.txt", expect: "Drupal" },
            { path: "/core/misc/drupal.js", expect: "Drupal" },
            { path: "/core/install.php", expect: "Drupal" },
            { path: "/user/login", expect: "form" }
        ],
        versionFiles: [
            { path: "/CHANGELOG.txt", pattern: /Drupal\s+([\d.]+)/i },
            { path: "/core/lib/Drupal.php", pattern: /VERSION\s*=\s*'([\d.]+)'/i }
        ]
    },
    {
        name: "Joomla",
        bodyPatterns: [
            "/administrator/", "/components/com_", "/templates/",
            "Joomla!", "/media/jui/", "task=user.login", "/modules/mod_"
        ],
        headerPatterns: [
            { header: "x-content-encoded-by", value: "joomla" },
            { header: "x-powered-by", value: "joomla" }
        ],
        pathPatterns: ["/administrator/", "/components/com_", "/media/jui/"],
        probeFiles: [
            { path: "/administrator/", expect: "Joomla" },
            { path: "/administrator/manifests/files/joomla.xml", expect: "version" },
            { path: "/language/en-GB/en-GB.xml", expect: "Joomla" },
            { path: "/README.txt", expect: "Joomla" }
        ],
        versionFiles: [
            { path: "/administrator/manifests/files/joomla.xml", pattern: /<version>([\d.]+)<\/version>/i },
            { path: "/language/en-GB/en-GB.xml", pattern: /<version>([\d.]+)<\/version>/i }
        ]
    },
    {
        name: "Magento",
        bodyPatterns: [
            "Mage.Cookies", "mage/cookies", "/skin/frontend/",
            "/static/frontend/", "Magento_", "catalogsearch/result", "/checkout/cart/"
        ],
        headerPatterns: [
            { header: "x-magento-vary", value: "" },
            { header: "x-magento-cache-control", value: "" },
            { header: "set-cookie", value: "mage-" }
        ],
        pathPatterns: ["/skin/frontend/", "/static/frontend/", "/catalog/product/"],
        probeFiles: [
            { path: "/magento_version", expect: "Magento" },
            { path: "/admin/", expect: "admin" },
            { path: "/RELEASE_NOTES.txt", expect: "Magento" }
        ],
        versionFiles: [
            { path: "/magento_version", pattern: /Magento[\/\s]*([\d.]+)/i }
        ]
    },
    {
        name: "Shopify",
        bodyPatterns: [
            "cdn.shopify.com", "Shopify.theme", "shopify-section",
            "myshopify.com", "shopify_analytics"
        ],
        headerPatterns: [
            { header: "x-shopify-stage", value: "" },
            { header: "x-shopid", value: "" },
            { header: "x-sorting-hat-shopid", value: "" },
            { header: "set-cookie", value: "_shopify_" }
        ],
        pathPatterns: [],
        probeFiles: [],
        versionFiles: []
    },
    {
        name: "Ghost",
        bodyPatterns: [
            "ghost-portal", "ghost/api/", "ghost-url",
            "content/themes/casper"
        ],
        headerPatterns: [
            { header: "x-powered-by", value: "ghost" },
            { header: "x-ghost-cache-status", value: "" }
        ],
        pathPatterns: ["/ghost/api/", "/content/themes/"],
        probeFiles: [
            { path: "/ghost/", expect: "ghost" },
            { path: "/ghost/api/v4/admin/site/", expect: "version" }
        ],
        versionFiles: [
            { path: "/ghost/api/v4/admin/site/", pattern: /"version"\s*:\s*"([\d.]+)"/i }
        ]
    },
    {
        name: "Squarespace",
        bodyPatterns: [
            "static.squarespace.com", "squarespace-headers",
            "sqs-slide-container", "squarespace.com/commerce"
        ],
        headerPatterns: [
            { header: "server", value: "squarespace" },
            { header: "x-servedby", value: "squarespace" }
        ],
        pathPatterns: [],
        probeFiles: [],
        versionFiles: []
    },
    {
        name: "Wix",
        bodyPatterns: [
            "static.wixstatic.com", "wix-code-sdk",
            "_wix_browser_sess", "X-Wix-"
        ],
        headerPatterns: [
            { header: "x-wix-request-id", value: "" },
            { header: "server", value: "pepyaka" }
        ],
        pathPatterns: [],
        probeFiles: [],
        versionFiles: []
    },
    {
        name: "Hugo",
        bodyPatterns: ["hugo-version", "powered by Hugo"],
        headerPatterns: [],
        pathPatterns: [],
        probeFiles: [],
        versionFiles: []
    },
    {
        name: "Django CMS",
        bodyPatterns: ["csrfmiddlewaretoken", "__django_"],
        // X-Frame-Options and an /admin/ path are on half the web; only the
        // csrftoken cookie and Django's form field are Django-specific.
        headerPatterns: [
            { header: "set-cookie", value: "csrftoken=" }
        ],
        pathPatterns: [],
        probeFiles: [
            { path: "/admin/", expect: "login" },
            { path: "/admin/login/", expect: "csrfmiddlewaretoken" }
        ],
        versionFiles: []
    }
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

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var host = getHost(url);
        var body = (resp.body || "").toLowerCase();
        var path = (req.path || "").toLowerCase();
        var issues = [];

        for (var s = 0; s < cmsSignatures.length; s++) {
            var cms = cmsSignatures[s];
            var cmsKey = host + ":" + cms.name;
            if (seenHosts[cmsKey]) continue;

            var detected = false;
            var evidence = [];

            for (var b = 0; b < cms.bodyPatterns.length; b++) {
                if (body.indexOf(cms.bodyPatterns[b].toLowerCase()) !== -1) {
                    detected = true;
                    evidence.push("Body contains: " + cms.bodyPatterns[b]);
                    break;
                }
            }

            if (!detected && resp.headers) {
                for (var h = 0; h < cms.headerPatterns.length; h++) {
                    var hp = cms.headerPatterns[h];
                    var headerVal = getHeader(resp.headers, hp.header);
                    if (headerVal !== null) {
                        if (hp.value === "" || headerVal.toLowerCase().indexOf(hp.value) !== -1) {
                            detected = true;
                            evidence.push("Header " + hp.header + ": " + headerVal);
                            break;
                        }
                    }
                }
            }

            if (!detected) {
                for (var p = 0; p < cms.pathPatterns.length; p++) {
                    if (path.indexOf(cms.pathPatterns[p].toLowerCase()) !== -1) {
                        detected = true;
                        evidence.push("Path matches: " + cms.pathPatterns[p]);
                        break;
                    }
                }
            }

            if (detected) {
                seenHosts[cmsKey] = true;
                issues.push({
                    name: "CMS Detected: " + cms.name,
                    detail: "The host " + host + " appears to be running " + cms.name + ". Evidence: " + evidence.join("; "),
                    severity: "info",
                    confidence: "tentative",
                    remediation: "Review " + cms.name + "-specific security hardening guides.",
                    url: url
                });
                callbacks.printOutput("[CMS Scanner] Detected " + cms.name + " on " + host + " (" + evidence.join("; ") + ")");
            }
        }

        // Evict old entries if cache grows too large
        var keys = Object.keys(seenHosts);
        if (keys.length > 500) {
            var removeCount = keys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenHosts[keys[r]];
            }
        }

        return issues;
    }
});

// --- Active context menu handlers ---

callbacks.addContextMenuItem("Detect CMS Platform", "detect-cms");
callbacks.registerContextMenuHandler("detect-cms", function(targetURL, requestData) {
    var baseUrl = getBaseUrl(targetURL);
    if (!baseUrl) {
        callbacks.printOutput("[CMS Scanner] Invalid URL: " + targetURL);
        return;
    }

    callbacks.printOutput("[CMS Scanner] Probing " + baseUrl + " for CMS signatures...");

    // First, fetch the main page for passive analysis
    var mainResp = helpers.makeHttpRequest("GET", baseUrl + "/", null, null);
    var mainBody = "";
    if (mainResp && mainResp.body) {
        mainBody = mainResp.body.toLowerCase();
    }

    var detected = [];

    for (var s = 0; s < cmsSignatures.length; s++) {
        var cms = cmsSignatures[s];
        var evidence = [];

        // Check main page body
        for (var b = 0; b < cms.bodyPatterns.length; b++) {
            if (mainBody.indexOf(cms.bodyPatterns[b].toLowerCase()) !== -1) {
                evidence.push("Homepage body contains: " + cms.bodyPatterns[b]);
            }
        }

        // Check main page headers
        if (mainResp && mainResp.headers) {
            for (var h = 0; h < cms.headerPatterns.length; h++) {
                var hp = cms.headerPatterns[h];
                var headerVal = getHeader(mainResp.headers, hp.header);
                if (headerVal !== null) {
                    if (hp.value === "" || headerVal.toLowerCase().indexOf(hp.value) !== -1) {
                        evidence.push("Header " + hp.header + ": " + headerVal);
                    }
                }
            }
        }

        // Probe CMS-specific files
        var probeFiles = cms.probeFiles || [];
        for (var pf = 0; pf < probeFiles.length; pf++) {
            var probeResp = helpers.makeHttpRequest("GET", baseUrl + probeFiles[pf].path, null, null);
            if (probeResp && probeResp.status >= 200 && probeResp.status < 400 && probeResp.body) {
                if (probeResp.body.toLowerCase().indexOf(probeFiles[pf].expect.toLowerCase()) !== -1) {
                    evidence.push("Probe " + probeFiles[pf].path + " matched (status " + probeResp.status + ")");
                }
            }
        }

        if (evidence.length > 0) {
            detected.push({ name: cms.name, evidence: evidence });
        }
    }

    if (detected.length === 0) {
        callbacks.printOutput("[CMS Scanner] No CMS detected at " + baseUrl);
        return;
    }

    callbacks.printOutput("[CMS Scanner] === CMS Detection Results for " + baseUrl + " ===");
    for (var d = 0; d < detected.length; d++) {
        callbacks.printOutput("[CMS Scanner] DETECTED: " + detected[d].name);
        for (var e = 0; e < detected[d].evidence.length; e++) {
            callbacks.printOutput("[CMS Scanner]   " + detected[d].evidence[e]);
        }
        helpers.createIssue(
            "CMS Detected: " + detected[d].name,
            "info",
            "Detected " + detected[d].name + " at " + baseUrl + ". Evidence: " + detected[d].evidence.join("; "),
            baseUrl
        );
    }
    callbacks.printOutput("[CMS Scanner] === End CMS detection ===");
});

callbacks.addContextMenuItem("Fingerprint WordPress / Drupal / Joomla", "fingerprint-cms");
callbacks.registerContextMenuHandler("fingerprint-cms", function(targetURL, requestData) {
    var baseUrl = getBaseUrl(targetURL);
    if (!baseUrl) {
        callbacks.printOutput("[CMS Scanner] Invalid URL: " + targetURL);
        return;
    }

    callbacks.printOutput("[CMS Scanner] Fingerprinting CMS version at " + baseUrl + "...");

    var versionableSignatures = [];
    for (var i = 0; i < cmsSignatures.length; i++) {
        if (cmsSignatures[i].versionFiles && cmsSignatures[i].versionFiles.length > 0) {
            versionableSignatures.push(cmsSignatures[i]);
        }
    }

    var foundVersions = [];

    for (var s = 0; s < versionableSignatures.length; s++) {
        var cms = versionableSignatures[s];
        callbacks.printOutput("[CMS Scanner] Checking " + cms.name + " version files...");

        for (var vf = 0; vf < cms.versionFiles.length; vf++) {
            var vFile = cms.versionFiles[vf];
            var resp = helpers.makeHttpRequest("GET", baseUrl + vFile.path, null, null);

            if (resp && resp.status >= 200 && resp.status < 400 && resp.body) {
                var verMatch = vFile.pattern.exec(resp.body);
                if (verMatch && verMatch[1]) {
                    foundVersions.push({
                        cms: cms.name,
                        version: verMatch[1],
                        source: vFile.path
                    });
                    callbacks.printOutput("[CMS Scanner]   " + cms.name + " version " + verMatch[1] + " (from " + vFile.path + ")");
                }
            }
        }

        // Also check for readme, changelog
        var metaFiles = ["/readme.txt", "/README.txt", "/CHANGELOG.txt", "/changelog.txt", "/LICENSE.txt"];
        for (var mf = 0; mf < metaFiles.length; mf++) {
            var metaResp = helpers.makeHttpRequest("GET", baseUrl + metaFiles[mf], null, null);
            if (metaResp && metaResp.status === 200 && metaResp.body && metaResp.body.length > 10) {
                callbacks.printOutput("[CMS Scanner]   Accessible: " + metaFiles[mf] + " (" + metaResp.body.length + " bytes)");
            }
        }
    }

    if (foundVersions.length === 0) {
        callbacks.printOutput("[CMS Scanner] No CMS version information found at " + baseUrl);
    } else {
        callbacks.printOutput("[CMS Scanner] === Version Fingerprinting Results ===");
        for (var fv = 0; fv < foundVersions.length; fv++) {
            callbacks.printOutput("[CMS Scanner]   " + foundVersions[fv].cms + " v" + foundVersions[fv].version + " (source: " + foundVersions[fv].source + ")");
            helpers.createIssue(
                "CMS Version: " + foundVersions[fv].cms + " " + foundVersions[fv].version,
                "low",
                "Detected " + foundVersions[fv].cms + " version " + foundVersions[fv].version + " at " + baseUrl + " from " + foundVersions[fv].source + ". Check for known vulnerabilities.",
                baseUrl
            );
        }
        callbacks.printOutput("[CMS Scanner] === End version fingerprinting ===");
    }
});

callbacks.printOutput("[CMS Scanner] Extension loaded — passive detection + 2 active context menu actions");
