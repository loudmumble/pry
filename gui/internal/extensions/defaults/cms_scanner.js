// CMS Scanner — CMS platform fingerprinting
// Detects WordPress, Drupal, Joomla, Magento, Shopify, Ghost, and other CMS platforms
// by checking response bodies and headers for telltale signatures.

registerExtenderCallbacks({
    extensionName: "CMS Scanner",
    extensionDescription: "Fingerprints CMS platforms (WordPress, Drupal, Joomla, Magento, Shopify, Ghost) from response signatures",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenHosts = {};

var cmsSignatures = [
    {
        name: "WordPress",
        bodyPatterns: [
            "wp-content/",
            "wp-includes/",
            "wp-login.php",
            "/wp-json/",
            "wp-emoji-release.min.js",
            "/xmlrpc.php",
            "wp-admin",
            "/wp-cron.php"
        ],
        headerPatterns: [
            { header: "x-powered-by", value: "wordpress" },
            { header: "link", value: "wp-json" },
            { header: "x-pingback", value: "xmlrpc.php" }
        ],
        pathPatterns: [
            "/wp-content/",
            "/wp-includes/",
            "/wp-admin/",
            "/wp-login.php"
        ]
    },
    {
        name: "Drupal",
        bodyPatterns: [
            "sites/default/files",
            "misc/drupal.js",
            "Drupal.settings",
            "drupal.js",
            "/core/misc/drupal.js",
            "data-drupal-"
        ],
        headerPatterns: [
            { header: "x-drupal-cache", value: "" },
            { header: "x-drupal-dynamic-cache", value: "" },
            { header: "x-generator", value: "drupal" }
        ],
        pathPatterns: [
            "/sites/default/",
            "/core/misc/",
            "/CHANGELOG.txt"
        ]
    },
    {
        name: "Joomla",
        bodyPatterns: [
            "/administrator/",
            "/components/com_",
            "/templates/",
            "Joomla!",
            "/media/jui/",
            "task=user.login",
            "/modules/mod_"
        ],
        headerPatterns: [
            { header: "x-content-encoded-by", value: "joomla" },
            { header: "x-powered-by", value: "joomla" }
        ],
        pathPatterns: [
            "/administrator/",
            "/components/",
            "/media/jui/"
        ]
    },
    {
        name: "Magento",
        bodyPatterns: [
            "Mage.Cookies",
            "mage/cookies",
            "/skin/frontend/",
            "/static/frontend/",
            "Magento_",
            "catalogsearch/result",
            "/checkout/cart/"
        ],
        headerPatterns: [
            { header: "x-magento-vary", value: "" },
            { header: "x-magento-cache-control", value: "" },
            { header: "set-cookie", value: "mage-" }
        ],
        pathPatterns: [
            "/skin/frontend/",
            "/static/frontend/",
            "/catalog/product/"
        ]
    },
    {
        name: "Shopify",
        bodyPatterns: [
            "cdn.shopify.com",
            "Shopify.theme",
            "shopify-section",
            "myshopify.com",
            "shopify_analytics"
        ],
        headerPatterns: [
            { header: "x-shopify-stage", value: "" },
            { header: "x-shopid", value: "" },
            { header: "x-sorting-hat-shopid", value: "" },
            { header: "set-cookie", value: "_shopify_" }
        ],
        pathPatterns: []
    },
    {
        name: "Ghost",
        bodyPatterns: [
            "ghost-portal",
            "ghost/api/",
            "ghost-url",
            "content/themes/casper"
        ],
        headerPatterns: [
            { header: "x-powered-by", value: "ghost" },
            { header: "x-ghost-cache-status", value: "" }
        ],
        pathPatterns: [
            "/ghost/api/",
            "/content/themes/"
        ]
    },
    {
        name: "Squarespace",
        bodyPatterns: [
            "static.squarespace.com",
            "squarespace-headers",
            "sqs-slide-container",
            "squarespace.com/commerce"
        ],
        headerPatterns: [
            { header: "server", value: "squarespace" },
            { header: "x-servedby", value: "squarespace" }
        ],
        pathPatterns: []
    },
    {
        name: "Wix",
        bodyPatterns: [
            "static.wixstatic.com",
            "wix-code-sdk",
            "_wix_browser_sess",
            "X-Wix-"
        ],
        headerPatterns: [
            { header: "x-wix-request-id", value: "" },
            { header: "server", value: "pepyaka" }
        ],
        pathPatterns: []
    },
    {
        name: "Hugo",
        bodyPatterns: [
            "hugo-version",
            "powered by Hugo"
        ],
        headerPatterns: [],
        pathPatterns: []
    },
    {
        name: "Django CMS",
        bodyPatterns: [
            "csrfmiddlewaretoken",
            "__django_"
        ],
        headerPatterns: [
            { header: "x-frame-options", value: "" },
            { header: "set-cookie", value: "csrftoken" }
        ],
        pathPatterns: [
            "/admin/"
        ]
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

            // Check body patterns
            for (var b = 0; b < cms.bodyPatterns.length; b++) {
                if (body.indexOf(cms.bodyPatterns[b].toLowerCase()) !== -1) {
                    detected = true;
                    evidence.push("Body contains: " + cms.bodyPatterns[b]);
                    break;
                }
            }

            // Check response headers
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

            // Check request path patterns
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
                    detail: "The host " + host + " appears to be running " + cms.name + ". Evidence: " + evidence.join("; ") + ". This information aids in identifying CMS-specific vulnerabilities and attack vectors.",
                    severity: "info",
                    confidence: "tentative",
                    remediation: "Review " + cms.name + "-specific security hardening guides. Check for known vulnerabilities in the detected CMS version.",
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

callbacks.addContextMenuItem("Detect CMS Platform", "scan");
callbacks.addContextMenuItem("Fingerprint WordPress / Drupal / Joomla", "fingerprint");
callbacks.printOutput("[CMS Scanner] Extension loaded — fingerprinting CMS platforms across " + cmsSignatures.length + " signatures");
