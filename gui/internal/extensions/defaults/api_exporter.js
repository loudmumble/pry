// API Exporter — Active OpenAPI 3.0 spec generation from proxy history
// Passive: Tracks unique API endpoints as they flow through the proxy.
// Active: Generates an OpenAPI 3.0 YAML skeleton from collected endpoints.

registerExtenderCallbacks({
    extensionName: "API Exporter",
    extensionDescription: "Aggregates discovered API endpoints and exports OpenAPI 3.0 specifications",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var apiEndpoints = {};
var endpointCount = 0;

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

function getQueryParams(url) {
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return [];
    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);

    var params = [];
    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx > 0) {
            params.push(pairs[i].substring(0, eqIdx));
        } else if (pairs[i].length > 0) {
            params.push(pairs[i]);
        }
    }
    params.sort();
    return params;
}

function getContentType(headers) {
    if (!headers) return "";
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            var ct = headers[keys[i]];
            var semicolon = ct.indexOf(";");
            if (semicolon !== -1) ct = ct.substring(0, semicolon);
            return ct.trim().toLowerCase();
        }
    }
    return "";
}

function generateEndpointKey(method, host, path, params) {
    return method + "|" + host + "|" + path + "|" + params.join(",");
}

// --- Passive proxy listener ---
callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var method = (req.method || "GET").toUpperCase();
        var host = getHost(req.url);
        var path = getPath(req.url);
        var queryParams = getQueryParams(req.url);
        var contentType = getContentType(req.headers);

        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return;

        var key = generateEndpointKey(method, host, path, queryParams);

        if (!apiEndpoints[key]) {
            apiEndpoints[key] = {
                method: method,
                host: host,
                path: path,
                queryParams: queryParams,
                contentType: contentType,
                responseStatus: (resp && resp.status) ? resp.status : 0,
                firstSeen: new Date().toISOString(),
                hitCount: 0
            };
            endpointCount++;

            var entry = apiEndpoints[key];
            var logLine = "[API Exporter] NEW " + entry.method + " " + entry.host + entry.path;
            if (entry.queryParams.length > 0) {
                logLine = logLine + " params=[" + entry.queryParams.join(", ") + "]";
            }
            if (entry.contentType) {
                logLine = logLine + " type=" + entry.contentType;
            }
            callbacks.printOutput(logLine);

            if (endpointCount % 25 === 0) {
                callbacks.printOutput("[API Exporter] " + endpointCount + " unique endpoints tracked");
            }
        }

        apiEndpoints[key].hitCount++;

        // Evict old entries if map grows too large
        var allKeys = Object.keys(apiEndpoints);
        if (allKeys.length > 2000) {
            var removeCount = allKeys.length - 1500;
            for (var r = 0; r < removeCount; r++) {
                delete apiEndpoints[allKeys[r]];
            }
            endpointCount = Object.keys(apiEndpoints).length;
        }
    },

    responseReceived: function(req, resp) {
        // Not needed
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Export API Spec (OpenAPI)", "export-openapi");
callbacks.registerContextMenuHandler("export-openapi", function(targetURL, requestData) {
    callbacks.printOutput("[API Exporter] Generating OpenAPI 3.0 specification...");

    // Collect endpoints, either from tracked endpoints or from proxy history
    var endpoints = [];
    var allKeys = Object.keys(apiEndpoints);

    // Filter to the target host if possible
    var targetHost = getHost(targetURL);

    if (allKeys.length > 0) {
        for (var i = 0; i < allKeys.length; i++) {
            var ep = apiEndpoints[allKeys[i]];
            if (!targetHost || ep.host === targetHost) {
                endpoints.push(ep);
            }
        }
    }

    // If no tracked endpoints, try to get from proxy history
    if (endpoints.length === 0) {
        callbacks.printOutput("[API Exporter] No tracked endpoints for " + targetHost + ". Querying proxy history...");
        var history = helpers.getProxyHistory(500);
        if (history && history.length > 0) {
            var seen = {};
            for (var h = 0; h < history.length; h++) {
                var entry = history[h];
                var entryHost = entry.host || getHost(entry.url || "");
                if (targetHost && entryHost !== targetHost) continue;

                var entryPath = entry.path || getPath(entry.url || "");
                var entryMethod = (entry.method || "GET").toUpperCase();

                if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(entryPath)) continue;

                var entryKey = entryMethod + "|" + entryPath;
                if (!seen[entryKey]) {
                    seen[entryKey] = true;
                    endpoints.push({
                        method: entryMethod,
                        host: entryHost,
                        path: entryPath,
                        queryParams: getQueryParams(entry.url || ""),
                        contentType: "",
                        responseStatus: entry.status || 200,
                        hitCount: 1
                    });
                }
            }
        }
    }

    if (endpoints.length === 0) {
        callbacks.printOutput("[API Exporter] No endpoints found. Browse some pages first to populate the API map.");
        return;
    }

    // Build OpenAPI spec
    var protocol = getProtocol(targetURL);
    var yaml = "openapi: '3.0.3'\n";
    yaml += "info:\n";
    yaml += "  title: " + targetHost + " API\n";
    yaml += "  description: Auto-generated from Pry proxy traffic\n";
    yaml += "  version: '1.0.0'\n";
    yaml += "servers:\n";
    yaml += "  - url: " + protocol + "://" + targetHost + "\n";
    yaml += "paths:\n";

    // Group endpoints by path
    var pathGroups = {};
    for (var pi = 0; pi < endpoints.length; pi++) {
        var ep = endpoints[pi];
        // Normalize path: replace numeric segments with {id}
        var normalizedPath = ep.path.replace(/\/\d+(?=\/|$)/g, "/{id}");
        // Replace UUIDs with {uuid}
        normalizedPath = normalizedPath.replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, "/{uuid}");

        if (!pathGroups[normalizedPath]) {
            pathGroups[normalizedPath] = {};
        }
        var methodLower = ep.method.toLowerCase();
        if (!pathGroups[normalizedPath][methodLower]) {
            pathGroups[normalizedPath][methodLower] = {
                params: ep.queryParams,
                contentType: ep.contentType,
                status: ep.responseStatus,
                hits: ep.hitCount
            };
        }
    }

    var pathNames = Object.keys(pathGroups);
    pathNames.sort();

    for (var pn = 0; pn < pathNames.length; pn++) {
        var pathName = pathNames[pn];
        yaml += "  " + pathName + ":\n";

        var methods = pathGroups[pathName];
        var methodNames = Object.keys(methods);
        methodNames.sort();

        for (var mn = 0; mn < methodNames.length; mn++) {
            var methodName = methodNames[mn];
            var methodData = methods[methodName];

            yaml += "    " + methodName + ":\n";
            yaml += "      summary: " + methodName.toUpperCase() + " " + pathName + "\n";
            yaml += "      responses:\n";

            var statusCode = methodData.status || 200;
            yaml += "        '" + statusCode + "':\n";
            yaml += "          description: Observed response\n";

            // Add query parameters
            if (methodData.params && methodData.params.length > 0) {
                yaml += "      parameters:\n";
                for (var qp = 0; qp < methodData.params.length; qp++) {
                    yaml += "        - name: " + methodData.params[qp] + "\n";
                    yaml += "          in: query\n";
                    yaml += "          schema:\n";
                    yaml += "            type: string\n";
                }
            }

            // Add path parameters if present
            if (pathName.indexOf("{id}") !== -1 || pathName.indexOf("{uuid}") !== -1) {
                if (!methodData.params || methodData.params.length === 0) {
                    yaml += "      parameters:\n";
                }
                if (pathName.indexOf("{id}") !== -1) {
                    yaml += "        - name: id\n";
                    yaml += "          in: path\n";
                    yaml += "          required: true\n";
                    yaml += "          schema:\n";
                    yaml += "            type: string\n";
                }
                if (pathName.indexOf("{uuid}") !== -1) {
                    yaml += "        - name: uuid\n";
                    yaml += "          in: path\n";
                    yaml += "          required: true\n";
                    yaml += "          schema:\n";
                    yaml += "            type: string\n";
                    yaml += "            format: uuid\n";
                }
            }

            // Add request body for POST/PUT/PATCH
            if (methodName === "post" || methodName === "put" || methodName === "patch") {
                var ct = methodData.contentType || "application/json";
                yaml += "      requestBody:\n";
                yaml += "        content:\n";
                yaml += "          " + ct + ":\n";
                yaml += "            schema:\n";
                yaml += "              type: object\n";
            }
        }
    }

    callbacks.printOutput("[API Exporter] === OpenAPI 3.0 Specification for " + targetHost + " ===");
    callbacks.printOutput(yaml);
    callbacks.printOutput("[API Exporter] === End OpenAPI spec (" + pathNames.length + " paths, " + endpoints.length + " endpoints) ===");
});

callbacks.printOutput("[API Exporter] Extension loaded — passive endpoint tracking + 1 active OpenAPI export action");
