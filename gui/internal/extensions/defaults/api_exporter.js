// API Exporter — API endpoint aggregation from proxied traffic
// Tracks unique {method, path, query_params, content_type} tuples per host
// and logs them in a structured format for export.

registerExtenderCallbacks({
    extensionName: "API Exporter",
    extensionDescription: "Aggregates discovered API endpoints from proxied traffic and logs them in a structured exportable format",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var method = (req.method || "GET").toUpperCase();
        var host = getHost(req.url);
        var path = getPath(req.url);
        var queryParams = getQueryParams(req.url);
        var contentType = getContentType(req.headers);

        // Skip static assets
        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return;

        var key = generateEndpointKey(method, host, path, queryParams);

        if (!apiEndpoints[key]) {
            apiEndpoints[key] = {
                method: method,
                host: host,
                path: path,
                queryParams: queryParams,
                contentType: contentType,
                firstSeen: new Date().toISOString(),
                hitCount: 0
            };
            endpointCount++;

            // Log new endpoint in structured format
            var entry = apiEndpoints[key];
            var logLine = "[API Exporter] NEW " + entry.method + " " + entry.host + entry.path;
            if (entry.queryParams.length > 0) {
                logLine = logLine + " params=[" + entry.queryParams.join(", ") + "]";
            }
            if (entry.contentType) {
                logLine = logLine + " type=" + entry.contentType;
            }
            callbacks.printOutput(logLine);

            // Periodically log summary
            if (endpointCount % 25 === 0) {
                var hosts = {};
                var allKeys = Object.keys(apiEndpoints);
                for (var i = 0; i < allKeys.length; i++) {
                    var ep = apiEndpoints[allKeys[i]];
                    if (!hosts[ep.host]) hosts[ep.host] = 0;
                    hosts[ep.host]++;
                }
                var hostNames = Object.keys(hosts);
                var summary = "[API Exporter] === SUMMARY: " + endpointCount + " unique endpoints across " + hostNames.length + " host(s) ===\n";
                for (var h = 0; h < hostNames.length; h++) {
                    summary = summary + "  " + hostNames[h] + ": " + hosts[hostNames[h]] + " endpoints\n";
                }
                console.log(summary);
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
        // Response processing not needed for endpoint tracking
    }
});

callbacks.addContextMenuItem("Export API Spec (OpenAPI)", "export");
callbacks.addContextMenuItem("Aggregate Discovered Endpoints", "aggregate");
callbacks.printOutput("[API Exporter] Extension loaded — aggregating API endpoints from proxied traffic");
