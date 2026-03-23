// Postman Integration — Postman Collection v2.1 formatter
// Formats proxied requests into Postman Collection v2.1 JSON items for import.

registerExtenderCallbacks({
    extensionName: "Postman Integration",
    extensionDescription: "Formats proxied requests into Postman Collection v2.1 JSON for copy-paste import",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var requestCount = 0;

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "unknown";
}

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

function getProtocol(url) {
    if (url.indexOf("https://") === 0) return "https";
    return "http";
}

function parseQueryParams(url) {
    var params = [];
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return params;

    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);

    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx > 0) {
            params.push({
                key: pairs[i].substring(0, eqIdx),
                value: pairs[i].substring(eqIdx + 1)
            });
        } else if (pairs[i].length > 0) {
            params.push({
                key: pairs[i],
                value: ""
            });
        }
    }
    return params;
}

function parseHeaders(headers) {
    if (!headers) return [];
    var result = [];
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        // Skip pseudo-headers and host (Postman handles these)
        var lower = keys[i].toLowerCase();
        if (lower === "host" || lower === "content-length" || lower.indexOf(":") === 0) continue;
        result.push({
            key: keys[i],
            value: headers[keys[i]]
        });
    }
    return result;
}

function getContentType(headers) {
    if (!headers) return "";
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            return headers[keys[i]];
        }
    }
    return "";
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var method = (req.method || "GET").toUpperCase();
        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var protocol = getProtocol(url);

        // Skip static assets
        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return;

        requestCount++;

        // Parse URL components for Postman format
        var pathSegments = path.split("/");
        var cleanSegments = [];
        for (var s = 0; s < pathSegments.length; s++) {
            if (pathSegments[s].length > 0) {
                cleanSegments.push(pathSegments[s]);
            }
        }

        var queryParams = parseQueryParams(url);
        var headerList = parseHeaders(req.headers);
        var contentType = getContentType(req.headers);

        // Build Postman item
        var postmanItem = {
            name: method + " " + path,
            request: {
                method: method,
                header: headerList,
                url: {
                    raw: url,
                    protocol: protocol,
                    host: host.split("."),
                    path: cleanSegments
                }
            }
        };

        // Add query params if present
        if (queryParams.length > 0) {
            postmanItem.request.url.query = queryParams;
        }

        // Add body if present
        if (req.body && req.body.length > 0) {
            var bodyObj = { mode: "raw", raw: req.body };
            if (contentType.indexOf("json") !== -1) {
                bodyObj.options = { raw: { language: "json" } };
            } else if (contentType.indexOf("xml") !== -1) {
                bodyObj.options = { raw: { language: "xml" } };
            }
            postmanItem.request.body = bodyObj;
        }

        // Log as Postman item JSON
        console.log("[Postman Item #" + requestCount + "] " + JSON.stringify(postmanItem));

        // Periodic collection wrapper log
        if (requestCount % 50 === 0) {
            callbacks.printOutput("[Postman Integration] " + requestCount + " requests captured. Use logged Postman items to build a collection.");
        }
    },

    responseReceived: function(req, resp) {
        // Response processing not needed for Postman export
    }
});

callbacks.addContextMenuItem("Export Request to Postman", "export");
callbacks.printOutput("[Postman Integration] Extension loaded — formatting proxied requests as Postman Collection v2.1 items");
