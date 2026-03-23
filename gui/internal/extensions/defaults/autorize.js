// Autorize — Authorization pattern detection
// Identifies Bearer/cookie-based auth, admin/privileged endpoints,
// and IDOR-susceptible parameters for authorization testing.

registerExtenderCallbacks({
    extensionName: "Autorize",
    extensionDescription: "Detects authorization patterns: auth headers, privileged endpoints, IDOR-susceptible parameters for auth testing",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenFindings = {};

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

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

// Privileged path patterns
var privilegedPaths = [
    "/admin", "/admin/", "/administrator",
    "/manage", "/management", "/manager",
    "/internal", "/internal/",
    "/dashboard", "/panel",
    "/console", "/control",
    "/superadmin", "/sysadmin",
    "/backoffice", "/back-office",
    "/staff", "/moderator",
    "/api/admin", "/api/internal",
    "/api/manage", "/api/v1/admin",
    "/api/v2/admin"
];

// IDOR-susceptible parameter names
var idorParams = [
    "id", "user_id", "userid", "uid",
    "account_id", "accountid", "account",
    "profile_id", "profileid",
    "order_id", "orderid",
    "doc_id", "docid", "document_id",
    "file_id", "fileid",
    "customer_id", "customerid",
    "invoice_id", "invoiceid",
    "org_id", "orgid", "organization_id",
    "project_id", "projectid",
    "tenant_id", "tenantid",
    "member_id", "memberid",
    "group_id", "groupid"
];

function extractParamNames(url) {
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
            params.push(pairs[i].substring(0, eqIdx).toLowerCase());
        }
    }
    return params;
}

function extractPathIds(path) {
    // Look for numeric or UUID-like segments in path: /users/123, /api/users/abc-def
    var segments = path.split("/");
    var ids = [];
    for (var i = 0; i < segments.length; i++) {
        if (/^[0-9]+$/.test(segments[i]) && segments[i].length > 0) {
            ids.push({ index: i, value: segments[i], prev: i > 0 ? segments[i - 1] : "" });
        } else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segments[i])) {
            ids.push({ index: i, value: segments[i], prev: i > 0 ? segments[i - 1] : "" });
        }
    }
    return ids;
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url).toLowerCase();
        var method = (req.method || "GET").toUpperCase();

        // Detect authorization headers
        var authHeader = getHeader(req.headers, "Authorization");
        if (authHeader) {
            var authKey = host + ":auth_type";
            if (!seenFindings[authKey]) {
                seenFindings[authKey] = true;
                var authType = "Unknown";
                if (authHeader.indexOf("Bearer ") === 0) authType = "Bearer token";
                else if (authHeader.indexOf("Basic ") === 0) authType = "Basic auth";
                else if (authHeader.indexOf("Digest ") === 0) authType = "Digest auth";
                else if (authHeader.indexOf("NTLM ") === 0) authType = "NTLM auth";

                callbacks.printOutput("[Autorize] Auth mechanism detected on " + host + ": " + authType + " — capture and replay with different privilege levels");
            }
        }

        // Detect cookie-based auth
        var cookie = getHeader(req.headers, "Cookie");
        if (cookie) {
            var cookieLower = cookie.toLowerCase();
            var sessionIndicators = ["session", "sid", "jsessionid", "phpsessid", "asp.net_sessionid", "auth", "token", "jwt"];
            for (var s = 0; s < sessionIndicators.length; s++) {
                if (cookieLower.indexOf(sessionIndicators[s]) !== -1) {
                    var cookieKey = host + ":session_cookie:" + sessionIndicators[s];
                    if (!seenFindings[cookieKey]) {
                        seenFindings[cookieKey] = true;
                        callbacks.printOutput("[Autorize] Session cookie pattern '" + sessionIndicators[s] + "' detected on " + host + " — test with different session values");
                    }
                    break;
                }
            }
        }

        // Detect privileged/admin endpoints
        for (var p = 0; p < privilegedPaths.length; p++) {
            if (path.indexOf(privilegedPaths[p]) !== -1) {
                var privKey = host + ":priv:" + privilegedPaths[p];
                if (!seenFindings[privKey]) {
                    seenFindings[privKey] = true;
                    callbacks.printOutput("[Autorize] PRIVILEGED endpoint accessed: " + method + " " + url + " — test with low-privilege and unauthenticated sessions");
                }
                break;
            }
        }

        // Detect IDOR-susceptible parameters in query string
        var queryParams = extractParamNames(url);
        for (var q = 0; q < queryParams.length; q++) {
            for (var id = 0; id < idorParams.length; id++) {
                if (queryParams[q] === idorParams[id]) {
                    var idorKey = host + ":idor_param:" + queryParams[q];
                    if (!seenFindings[idorKey]) {
                        seenFindings[idorKey] = true;
                        callbacks.printOutput("[Autorize] IDOR-susceptible parameter '" + queryParams[q] + "' at " + url + " — test with different user IDs");
                    }
                    break;
                }
            }
        }

        // Detect IDOR via numeric/UUID path segments
        var pathIds = extractPathIds(getPath(url));
        for (var pi = 0; pi < pathIds.length; pi++) {
            var pathIdKey = host + ":idor_path:" + pathIds[pi].prev + "/{id}";
            if (!seenFindings[pathIdKey]) {
                seenFindings[pathIdKey] = true;
                callbacks.printOutput("[Autorize] IDOR-susceptible path ID: /" + pathIds[pi].prev + "/" + pathIds[pi].value + " at " + url + " — test with other IDs");
            }
        }

        // Evict cache
        var fKeys = Object.keys(seenFindings);
        if (fKeys.length > 1000) {
            var removeCount = fKeys.length - 800;
            for (var r = 0; r < removeCount; r++) {
                delete seenFindings[fKeys[r]];
            }
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (!resp) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url).toLowerCase();

        // Detect endpoints that return different data based on auth
        // Flag responses to privileged paths that return 200 (potentially missing auth check)
        for (var p = 0; p < privilegedPaths.length; p++) {
            if (path.indexOf(privilegedPaths[p]) !== -1 && resp.status === 200) {
                var successKey = host + ":priv_success:" + privilegedPaths[p];
                if (!seenFindings[successKey]) {
                    seenFindings[successKey] = true;
                    callbacks.printOutput("[Autorize] Privileged endpoint " + path + " returned 200 OK — verify authorization is enforced (try without auth headers)");
                }
                break;
            }
        }
    }
});

callbacks.addContextMenuItem("Test Authorization Bypass", "scan");
callbacks.addContextMenuItem("Detect IDOR Parameters", "test-idor");
callbacks.addContextMenuItem("Check Privilege Escalation", "test-privesc");
callbacks.printOutput("[Autorize] Extension loaded — detecting authorization patterns and IDOR indicators");
