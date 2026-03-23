// Link Finder — Endpoint extraction from JavaScript and HTML
// Extracts relative paths, absolute URLs, API routes, and file references from responses.

registerExtenderCallbacks({
    extensionName: "Link Finder",
    extensionDescription: "Extracts endpoints, URLs, API routes, and file references from JavaScript and HTML responses",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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
        pattern: /(?:href|src|action|data-url)\s*=\s*["']([^"'\s][^"']*)['"]/gi
    },
    {
        name: "Fetch/XHR URL",
        pattern: /(?:fetch|XMLHttpRequest|\.open|\.ajax|axios\.(?:get|post|put|delete|patch))\s*\(\s*["']([^"']+)['"]/g
    },
    {
        name: "Window Location",
        pattern: /(?:window\.location|location\.href|location\.assign|location\.replace)\s*=\s*["']([^"']+)['"]/g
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
        var found = {};
        var allLinks = [];

        for (var p = 0; p < linkPatterns.length; p++) {
            var regex = linkPatterns[p].pattern;
            regex.lastIndex = 0;
            var match;
            var count = 0;

            while ((match = regex.exec(body)) !== null && count < 50) {
                var link = match[1];
                if (!link) continue;

                link = link.replace(/[\s\r\n]+/g, "");

                if (shouldExclude(link)) continue;

                var lower = link.toLowerCase();
                if (!found[lower]) {
                    found[lower] = true;
                    allLinks.push(link);
                }
                count++;
            }
        }

        if (allLinks.length === 0) return [];

        var display = allLinks.slice(0, 30);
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

callbacks.addContextMenuItem("Find Hidden Links / Endpoints", "scan");
callbacks.addContextMenuItem("Extract All URLs from Response", "extract-urls");
callbacks.printOutput("[Link Finder] Extension loaded — extracting endpoints from JavaScript and HTML responses");
