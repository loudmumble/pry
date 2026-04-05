// Link Finder — Active + Passive endpoint extraction from JavaScript and HTML
// Passive: Extracts URLs from responses flowing through the proxy.
// Active: Fetches a URL and extracts all links, paths, and endpoints.

registerExtenderCallbacks({
    extensionName: "Link Finder",
    extensionDescription: "Extracts endpoints, URLs, API routes, and file references from JavaScript and HTML responses",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

function getContentType(headers) {
    if (!headers) return "";
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            return headers[keys[i]].toLowerCase();
        }
    }
    return "";
}

var linkPatterns = [
    {
        name: "Absolute URL",
        pattern: /["'](https?:\/\/[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(?::[0-9]+)?(?:\/[a-zA-Z0-9_\-\.\/\?&=%#~]*)?)['"]/g
    },
    {
        name: "Relative Path",
        pattern: /["'](\/[a-zA-Z0-9_\-\.][a-zA-Z0-9_\-\.\/]*(?:\?[a-zA-Z0-9_\-\.\/&=%]*)?)['"]/g
    },
    {
        name: "API Route",
        pattern: /["'](\/(?:api|rest|graphql|v[1-9])\/[a-zA-Z0-9_\-\.\/]*)['"]/g
    },
    {
        name: "File Reference",
        pattern: /["']([a-zA-Z0-9_\-\.\/]+\.(?:js|json|xml|config|yml|yaml|conf|cfg|ini|env|sql|csv|log|bak|old|tmp))['"]/g
    },
    {
        name: "Href/Src Attribute",
        pattern: /(?:href|src|action|data-url|data-src|data-href|data-action)\s*=\s*["']([^"'\s][^"']*)['"]/gi
    },
    {
        name: "Fetch/XHR URL",
        pattern: /(?:fetch|XMLHttpRequest|\.open|\.ajax|axios\.(?:get|post|put|delete|patch))\s*\(\s*["']([^"']+)['"]/g
    },
    {
        name: "Window Location",
        pattern: /(?:window\.location|location\.href|location\.assign|location\.replace)\s*=\s*["']([^"']+)['"]/g
    },
    {
        name: "Form Action",
        pattern: /<form[^>]+action\s*=\s*["']([^"']+)["']/gi
    },
    {
        name: "Link Tag",
        pattern: /<link[^>]+href\s*=\s*["']([^"']+)["']/gi
    },
    {
        name: "Script Src",
        pattern: /<script[^>]+src\s*=\s*["']([^"']+)["']/gi
    },
    {
        name: "Image Src",
        pattern: /<img[^>]+src\s*=\s*["']([^"']+)["']/gi
    },
    {
        name: "Iframe Src",
        pattern: /<iframe[^>]+src\s*=\s*["']([^"']+)["']/gi
    }
];

var excludePatterns = [
    /^javascript:/i,
    /^data:/i,
    /^mailto:/i,
    /^tel:/i,
    /^#/,
    /^\/\/$/,
    /^\/$/,
    /\.(?:png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|css)(?:\?|$)/i
];

function shouldExclude(url) {
    for (var i = 0; i < excludePatterns.length; i++) {
        if (excludePatterns[i].test(url)) return true;
    }
    if (url.length < 2 || url.length > 500) return true;
    return false;
}

function extractLinks(body) {
    var found = {};
    var allLinks = [];

    for (var p = 0; p < linkPatterns.length; p++) {
        var regex = linkPatterns[p].pattern;
        regex.lastIndex = 0;
        var match;
        var count = 0;

        while ((match = regex.exec(body)) !== null && count < 100) {
            var link = match[1];
            if (!link) continue;

            link = link.replace(/[\s\r\n]+/g, "");

            if (shouldExclude(link)) continue;

            var lower = link.toLowerCase();
            if (!found[lower]) {
                found[lower] = linkPatterns[p].name;
                allLinks.push({ url: link, source: linkPatterns[p].name });
            }
            count++;
        }
    }
    return allLinks;
}

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !resp.body) return [];
        if (!req || !req.url) return [];

        var contentType = getContentType(resp.headers);
        var body = resp.body;

        var isRelevant = contentType.indexOf("javascript") !== -1 ||
                         contentType.indexOf("html") !== -1 ||
                         contentType.indexOf("json") !== -1 ||
                         body.indexOf("<script") !== -1;

        if (!isRelevant) return [];

        var url = req.url;
        var allLinks = extractLinks(body);

        if (allLinks.length === 0) return [];

        var display = [];
        for (var i = 0; i < allLinks.length && i < 30; i++) {
            display.push(allLinks[i].url);
        }
        var linkList = display.join("\n");
        if (allLinks.length > 30) {
            linkList = linkList + "\n... and " + (allLinks.length - 30) + " more";
        }

        callbacks.printOutput("[Link Finder] Extracted " + allLinks.length + " unique endpoints from " + url);

        return [{
            name: "Link Finder: " + allLinks.length + " endpoints discovered",
            detail: "Extracted " + allLinks.length + " unique endpoint(s) from " + url + ":\n" + linkList,
            severity: "info",
            confidence: "certain",
            remediation: "Review discovered endpoints for unauthorized access, hidden functionality, and sensitive data exposure.",
            url: url
        }];
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Discover Hidden Links", "discover-links");
callbacks.registerContextMenuHandler("discover-links", function(targetURL, requestData) {
    callbacks.printOutput("[Link Finder] Fetching " + targetURL + " to discover hidden links...");
    var resp = helpers.makeHttpRequest("GET", targetURL, null, null);
    if (!resp || !resp.body) {
        callbacks.printOutput("[Link Finder] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[Link Finder] Received " + resp.body.length + " bytes (status " + resp.status + ")");

    var allLinks = extractLinks(resp.body);

    if (allLinks.length === 0) {
        callbacks.printOutput("[Link Finder] No links discovered at " + targetURL);
        return;
    }

    // Categorize links
    var categories = {};
    for (var i = 0; i < allLinks.length; i++) {
        var src = allLinks[i].source;
        if (!categories[src]) categories[src] = [];
        categories[src].push(allLinks[i].url);
    }

    callbacks.printOutput("[Link Finder] === " + allLinks.length + " Unique Links from " + targetURL + " ===");
    var catNames = Object.keys(categories);
    for (var c = 0; c < catNames.length; c++) {
        var links = categories[catNames[c]];
        callbacks.printOutput("[Link Finder] -- " + catNames[c] + " (" + links.length + ") --");
        for (var j = 0; j < links.length; j++) {
            callbacks.printOutput("[Link Finder]   " + links[j]);
        }
    }
    callbacks.printOutput("[Link Finder] === End of link discovery ===");

    // Report interesting findings to tracker
    var interestingPatterns = [/\/admin/i, /\/api\//i, /\/internal\//i, /\/debug/i, /\/config/i, /\.env/i, /\.bak/i, /\.old/i, /\.sql/i];
    for (var li = 0; li < allLinks.length; li++) {
        for (var pi = 0; pi < interestingPatterns.length; pi++) {
            if (interestingPatterns[pi].test(allLinks[li].url)) {
                helpers.createIssue(
                    "Hidden Link: " + allLinks[li].url,
                    "info",
                    "Discovered potentially interesting link at " + targetURL + ": " + allLinks[li].url + " (source: " + allLinks[li].source + ")",
                    targetURL
                );
                break;
            }
        }
    }
});

callbacks.printOutput("[Link Finder] Extension loaded — passive extraction + 1 active context menu action");
