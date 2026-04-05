// Postman Integration — Active Postman Collection v2.1 export
// Passive: Tracks requests flowing through the proxy.
// Active: Formats a request as a Postman collection JSON item.

registerExtenderCallbacks({
    extensionName: "Postman Integration",
    extensionDescription: "Exports proxied requests as Postman Collection v2.1 JSON items",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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

function buildPostmanItem(method, url, headers, body) {
    var host = getHost(url);
    var path = getPath(url);
    var protocol = getProtocol(url);

    var pathSegments = path.split("/");
    var cleanSegments = [];
    for (var s = 0; s < pathSegments.length; s++) {
        if (pathSegments[s].length > 0) {
            cleanSegments.push(pathSegments[s]);
        }
    }

    var queryParams = parseQueryParams(url);
    var headerList = parseHeaders(headers);
    var contentType = getContentType(headers);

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

    if (queryParams.length > 0) {
        postmanItem.request.url.query = queryParams;
    }

    if (body && body.length > 0) {
        var bodyObj = { mode: "raw", raw: body };
        if (contentType.indexOf("json") !== -1) {
            bodyObj.options = { raw: { language: "json" } };
        } else if (contentType.indexOf("xml") !== -1) {
            bodyObj.options = { raw: { language: "xml" } };
        }
        postmanItem.request.body = bodyObj;
    }

    return postmanItem;
}

// --- Passive proxy listener ---
callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var method = (req.method || "GET").toUpperCase();
        var path = getPath(req.url);

        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return;

        requestCount++;

        if (requestCount % 50 === 0) {
            callbacks.printOutput("[Postman Integration] " + requestCount + " requests captured.");
        }
    },

    responseReceived: function(req, resp) {
        // Not needed for Postman export
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Export Request to Postman", "export-postman");
callbacks.registerContextMenuHandler("export-postman", function(targetURL, requestData) {
    callbacks.printOutput("[Postman Integration] Exporting request to Postman format...");

    var method = "GET";
    var headers = {};
    var body = "";

    if (requestData) {
        if (requestData.method) method = requestData.method;
        if (requestData.headers) headers = requestData.headers;
        if (requestData.body) body = requestData.body;
    }

    var item = buildPostmanItem(method, targetURL, headers, body);

    // Wrap as a complete Postman collection
    var collection = {
        info: {
            name: "Pry Export — " + getHost(targetURL),
            description: "Exported from Pry proxy on " + new Date().toISOString(),
            schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        },
        item: [item]
    };

    var json = JSON.stringify(collection, null, 2);

    callbacks.printOutput("[Postman Integration] === Postman Collection JSON ===");
    callbacks.printOutput(json);
    callbacks.printOutput("[Postman Integration] === End Postman JSON (copy above to import into Postman) ===");
});

callbacks.printOutput("[Postman Integration] Extension loaded — passive request tracking + 1 active export action");
