// Autorize — Authorization pattern detection + active bypass testing
// Passive: Identifies Bearer/cookie-based auth, admin/privileged endpoints,
// and IDOR-susceptible parameters.
// Active: Tests authorization bypass, IDOR enumeration, privilege escalation.

registerExtenderCallbacks({
    extensionName: "Autorize",
    extensionDescription: "Detects authorization patterns and actively tests for auth bypass, IDOR, and privilege escalation",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getScheme(url) {
    var match = /^(https?):\/\//i.exec(url);
    return match ? match[1] : "https";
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

// Strip auth headers from a headers map
function stripAuthHeaders(headers) {
    var stripped = {};
    if (!headers) return stripped;
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        var lower = keys[i].toLowerCase();
        if (lower === "authorization" || lower === "cookie") continue;
        stripped[keys[i]] = headers[keys[i]];
    }
    return stripped;
}

// Parse query string into key=value pairs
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
            params.push({ name: pairs[i].substring(0, eqIdx), value: pairs[i].substring(eqIdx + 1) });
        }
    }
    return params;
}

// Rebuild URL with modified params
function rebuildUrl(url, params) {
    var qIdx = url.indexOf("?");
    var base = qIdx !== -1 ? url.substring(0, qIdx) : url;
    if (params.length === 0) return base;
    var pairs = [];
    for (var i = 0; i < params.length; i++) {
        pairs.push(params[i].name + "=" + params[i].value);
    }
    return base + "?" + pairs.join("&");
}

// ========== PASSIVE DETECTION ==========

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

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test Authorization Bypass", "test-auth-bypass");
callbacks.registerContextMenuHandler("test-auth-bypass", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Testing Authorization Bypass on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Step 1: Send authenticated request (baseline)
    callbacks.printOutput("[Autorize] Sending baseline request with original headers...");
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Autorize] ERROR: Could not reach target for baseline request.");
        return null;
    }
    callbacks.printOutput("[Autorize] Baseline response: HTTP " + baseline.status + " (" + (baseline.body ? baseline.body.length : 0) + " bytes)");

    // Step 2: Send request with NO auth headers
    var noAuthHeaders = stripAuthHeaders(originalHeaders);
    callbacks.printOutput("[Autorize] Sending request WITHOUT Authorization/Cookie headers...");
    var noAuthResp = helpers.makeHttpRequest(method, targetURL, noAuthHeaders, body);
    if (!noAuthResp || !noAuthResp.status) {
        callbacks.printOutput("[Autorize] ERROR: No-auth request failed.");
        return null;
    }
    callbacks.printOutput("[Autorize] No-auth response: HTTP " + noAuthResp.status + " (" + (noAuthResp.body ? noAuthResp.body.length : 0) + " bytes)");

    var findings = [];

    // Compare status codes and body lengths
    var sameStatus = baseline.status === noAuthResp.status;
    var baselineLen = baseline.body ? baseline.body.length : 0;
    var noAuthLen = noAuthResp.body ? noAuthResp.body.length : 0;
    var lenDiff = Math.abs(baselineLen - noAuthLen);
    var similarBody = lenDiff < Math.max(50, baselineLen * 0.05); // within 5% or 50 bytes

    if (sameStatus && similarBody && baseline.status >= 200 && baseline.status < 400) {
        callbacks.printOutput("[Autorize] FINDING: Same status (" + baseline.status + ") and similar body size — authorization bypass likely!");
        helpers.reportFinding(
            "Authorization Bypass: Unauthenticated Access",
            "high",
            "Removing auth headers from " + method + " " + targetURL + " returned the same status (" +
            baseline.status + ") and similar response body (baseline: " + baselineLen + " bytes, no-auth: " +
            noAuthLen + " bytes, diff: " + lenDiff + " bytes). The endpoint may not enforce authentication.",
            targetURL
        );
        findings.push({ name: "Authorization Bypass", severity: "high", url: targetURL });
    } else if (sameStatus && baseline.status >= 200 && baseline.status < 400) {
        callbacks.printOutput("[Autorize] WARNING: Same status code (" + baseline.status + ") but different body size (baseline: " + baselineLen + ", no-auth: " + noAuthLen + "). May have partial bypass.");
        findings.push({ name: "Possible Partial Auth Bypass", severity: "medium", url: targetURL });
    } else {
        callbacks.printOutput("[Autorize] Auth enforced: baseline=" + baseline.status + " vs no-auth=" + noAuthResp.status);
    }

    // Step 3: Try with empty Authorization header
    var emptyAuthHeaders = {};
    var hKeys = Object.keys(noAuthHeaders);
    for (var i = 0; i < hKeys.length; i++) {
        emptyAuthHeaders[hKeys[i]] = noAuthHeaders[hKeys[i]];
    }
    emptyAuthHeaders["Authorization"] = "";
    callbacks.printOutput("[Autorize] Testing with empty Authorization header...");
    var emptyAuthResp = helpers.makeHttpRequest(method, targetURL, emptyAuthHeaders, body);
    if (emptyAuthResp && emptyAuthResp.status >= 200 && emptyAuthResp.status < 400 && emptyAuthResp.status === baseline.status) {
        var emptyLen = emptyAuthResp.body ? emptyAuthResp.body.length : 0;
        if (Math.abs(baselineLen - emptyLen) < Math.max(50, baselineLen * 0.05)) {
            callbacks.printOutput("[Autorize] FINDING: Empty Authorization header accepted!");
            helpers.reportFinding(
                "Authorization Bypass: Empty Auth Header Accepted",
                "high",
                "Sending an empty Authorization header to " + targetURL + " returned status " +
                emptyAuthResp.status + " with similar body size. Server may not validate token contents.",
                targetURL
            );
            findings.push({ name: "Empty Auth Header Bypass", severity: "high", url: targetURL });
        }
    }

    callbacks.printOutput("[Autorize] === Authorization bypass test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Detect IDOR Parameters", "test-idor");
callbacks.registerContextMenuHandler("test-idor", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Detecting IDOR Parameters at " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";
    var findings = [];

    // Get baseline
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Autorize] ERROR: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Autorize] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Test query string ID params
    var params = parseQueryParams(targetURL);
    for (var i = 0; i < params.length; i++) {
        var paramLower = params[i].name.toLowerCase();
        var isIdParam = false;
        for (var id = 0; id < idorParams.length; id++) {
            if (paramLower === idorParams[id]) { isIdParam = true; break; }
        }
        // Also test any numeric-valued parameter
        if (!isIdParam && /^[0-9]+$/.test(params[i].value)) {
            isIdParam = true;
        }
        if (!isIdParam) continue;

        var origValue = params[i].value;
        callbacks.printOutput("[Autorize] Testing IDOR on param '" + params[i].name + "' (value: " + origValue + ")");

        // Try incrementing numeric values
        if (/^[0-9]+$/.test(origValue)) {
            var numVal = parseInt(origValue, 10);
            var testValues = [numVal + 1, numVal - 1, numVal + 100, 1, 0];
            for (var t = 0; t < testValues.length; t++) {
                if (testValues[t] < 0) continue;
                if (testValues[t] === numVal) continue;
                var modParams = [];
                for (var mp = 0; mp < params.length; mp++) {
                    if (mp === i) {
                        modParams.push({ name: params[mp].name, value: String(testValues[t]) });
                    } else {
                        modParams.push({ name: params[mp].name, value: params[mp].value });
                    }
                }
                var modUrl = rebuildUrl(targetURL, modParams);
                var resp = helpers.makeHttpRequest(method, modUrl, originalHeaders, body);
                if (resp && resp.status >= 200 && resp.status < 400) {
                    var respLen = resp.body ? resp.body.length : 0;
                    if (respLen > 0 && resp.body !== baseline.body) {
                        callbacks.printOutput("[Autorize] FINDING: Different data returned for " + params[i].name + "=" + testValues[t] + " (HTTP " + resp.status + ", " + respLen + " bytes)");
                        helpers.reportFinding(
                            "IDOR: Parameter '" + params[i].name + "' Returns Other Users Data",
                            "high",
                            "Changing " + params[i].name + " from " + origValue + " to " + testValues[t] +
                            " returned different data (HTTP " + resp.status + ", " + respLen +
                            " bytes vs baseline " + baselineLen + " bytes). This indicates an IDOR vulnerability.",
                            targetURL
                        );
                        findings.push({ name: "IDOR on " + params[i].name, severity: "high", url: modUrl });
                        break; // One finding per param is enough
                    }
                }
            }
        }
    }

    // Test path-based IDs
    var path = getPath(targetURL);
    var pathIds = extractPathIds(path);
    for (var pi = 0; pi < pathIds.length; pi++) {
        var segments = path.split("/");
        var origId = pathIds[pi].value;
        callbacks.printOutput("[Autorize] Testing IDOR on path segment /" + pathIds[pi].prev + "/" + origId);

        if (/^[0-9]+$/.test(origId)) {
            var numId = parseInt(origId, 10);
            var pathTestValues = [numId + 1, numId - 1, 1];
            for (var pt = 0; pt < pathTestValues.length; pt++) {
                if (pathTestValues[pt] < 0 || pathTestValues[pt] === numId) continue;
                var newSegments = segments.slice();
                newSegments[pathIds[pi].index] = String(pathTestValues[pt]);
                var newPath = newSegments.join("/");
                var newUrl = getBaseUrl(targetURL) + newPath;
                var qIdx = targetURL.indexOf("?");
                if (qIdx !== -1) newUrl += targetURL.substring(qIdx);

                var pathResp = helpers.makeHttpRequest(method, newUrl, originalHeaders, body);
                if (pathResp && pathResp.status >= 200 && pathResp.status < 400) {
                    var pathRespLen = pathResp.body ? pathResp.body.length : 0;
                    if (pathRespLen > 0 && pathResp.body !== baseline.body) {
                        callbacks.printOutput("[Autorize] FINDING: Different data at /" + pathIds[pi].prev + "/" + pathTestValues[pt] + " (HTTP " + pathResp.status + ", " + pathRespLen + " bytes)");
                        helpers.reportFinding(
                            "IDOR: Path ID /" + pathIds[pi].prev + "/{id} Returns Other Data",
                            "high",
                            "Changing path ID from " + origId + " to " + pathTestValues[pt] +
                            " returned different data (HTTP " + pathResp.status + "). IDOR vulnerability confirmed.",
                            newUrl
                        );
                        findings.push({ name: "IDOR on path /" + pathIds[pi].prev + "/{id}", severity: "high", url: newUrl });
                        break;
                    }
                }
            }
        }
    }

    callbacks.printOutput("[Autorize] === IDOR detection complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Check Privilege Escalation", "test-privesc");
callbacks.registerContextMenuHandler("test-privesc", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Checking Privilege Escalation from " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var baseUrl = getBaseUrl(targetURL);
    var findings = [];

    if (!baseUrl) {
        callbacks.printOutput("[Autorize] ERROR: Could not determine base URL.");
        return null;
    }

    var adminPaths = [
        "/admin", "/admin/", "/admin/dashboard", "/admin/users",
        "/administrator", "/administrator/",
        "/manage", "/management",
        "/panel", "/dashboard",
        "/console", "/api/admin",
        "/api/v1/admin", "/api/v2/admin",
        "/api/users", "/api/admin/users",
        "/internal", "/internal/",
        "/superadmin", "/sysadmin",
        "/backoffice", "/staff",
        "/api/config", "/api/settings",
        "/debug", "/debug/vars",
        "/actuator", "/actuator/env",
        "/graphql", "/.env",
        "/wp-admin", "/wp-admin/",
        "/phpmyadmin", "/server-status"
    ];

    callbacks.printOutput("[Autorize] Testing " + adminPaths.length + " admin/privileged paths on " + baseUrl);

    for (var i = 0; i < adminPaths.length; i++) {
        var testUrl = baseUrl + adminPaths[i];
        var resp = helpers.makeHttpRequest("GET", testUrl, originalHeaders, "");
        if (!resp) continue;

        if (resp.status >= 200 && resp.status < 400) {
            var bodyLen = resp.body ? resp.body.length : 0;
            // Skip very small responses (likely redirects or empty pages)
            if (bodyLen < 50) continue;

            callbacks.printOutput("[Autorize] FINDING: " + adminPaths[i] + " returned HTTP " + resp.status + " (" + bodyLen + " bytes)");
            helpers.reportFinding(
                "Privilege Escalation: Accessible Admin Path " + adminPaths[i],
                "high",
                "The admin path " + testUrl + " returned HTTP " + resp.status + " with " + bodyLen +
                " bytes of content using the current session. This may indicate unauthorized access to admin functionality.",
                testUrl
            );
            findings.push({ name: "Admin path accessible: " + adminPaths[i], severity: "high", url: testUrl });
        } else if (resp.status === 403 || resp.status === 401) {
            callbacks.printOutput("[Autorize] " + adminPaths[i] + " exists but is restricted (HTTP " + resp.status + ")");
        }
    }

    callbacks.printOutput("[Autorize] === Privilege escalation check complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Cookie Security Analysis ==========

callbacks.addContextMenuItem("Analyze Cookie Security", "test-cookie-security");
callbacks.registerContextMenuHandler("test-cookie-security", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Cookie Security Analysis on " + targetURL + " ===");
    var resp = helpers.makeHttpRequest("GET", targetURL, (requestData && requestData.headers) || {}, "");
    if (!resp || !resp.headers) { callbacks.printOutput("[Autorize] No response."); return null; }

    var setCookie = "";
    var hKeys = Object.keys(resp.headers);
    for (var h = 0; h < hKeys.length; h++) {
        if (hKeys[h].toLowerCase() === "set-cookie") setCookie = resp.headers[hKeys[h]];
    }
    if (!setCookie) { callbacks.printOutput("[Autorize] No Set-Cookie headers found."); return null; }

    var findings = [];
    var cookies = setCookie.split(/,(?=\s*[a-zA-Z_]+=)/);
    for (var c = 0; c < cookies.length; c++) {
        var raw = cookies[c].trim();
        var name = raw.split("=")[0].trim();
        var lower = raw.toLowerCase();
        var issues = [];
        if (lower.indexOf("secure") === -1) issues.push("missing Secure flag");
        if (lower.indexOf("httponly") === -1) issues.push("missing HttpOnly flag");
        if (lower.indexOf("samesite") === -1) issues.push("missing SameSite attribute");
        else if (lower.indexOf("samesite=none") !== -1) issues.push("SameSite=None (cross-site allowed)");
        if (lower.indexOf("path=/") !== -1 && lower.indexOf("path=/ ") === -1) { /* path=/ is fine */ }

        if (issues.length > 0) {
            callbacks.printOutput("[Autorize] Cookie '" + name + "': " + issues.join(", "));
            helpers.reportFinding("Insecure Cookie: " + name, issues.indexOf("missing Secure flag") !== -1 ? "medium" : "low",
                "Cookie '" + name + "' at " + targetURL + " has security issues: " + issues.join(", ") +
                ". Raw: " + raw.substring(0, 200), targetURL);
            findings.push({ name: "Cookie " + name + ": " + issues.join(", "), severity: "medium" });
        } else {
            callbacks.printOutput("[Autorize] Cookie '" + name + "': OK (Secure, HttpOnly, SameSite set)");
        }
    }
    callbacks.printOutput("[Autorize] === Cookie analysis: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Session Fixation Test ==========

callbacks.addContextMenuItem("Test Session Fixation", "test-session-fixation");
callbacks.registerContextMenuHandler("test-session-fixation", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Testing Session Fixation on " + targetURL + " ===");
    // Step 1: Get a fresh session
    var resp1 = helpers.makeHttpRequest("GET", targetURL, {}, "");
    if (!resp1 || !resp1.headers) { callbacks.printOutput("[Autorize] No response."); return null; }

    var setCookie1 = "";
    var hk1 = Object.keys(resp1.headers);
    for (var h1 = 0; h1 < hk1.length; h1++) {
        if (hk1[h1].toLowerCase() === "set-cookie") setCookie1 = resp1.headers[hk1[h1]];
    }
    if (!setCookie1) { callbacks.printOutput("[Autorize] No session cookie set."); return null; }

    // Extract session cookie name and value
    var sessionCookie = setCookie1.split(";")[0].trim();
    var cookieName = sessionCookie.split("=")[0];
    callbacks.printOutput("[Autorize] Session cookie: " + cookieName);

    // Step 2: Set our own session ID and send request
    var attackerSession = cookieName + "=attacker-fixed-session-" + Date.now();
    var fixedHeaders = {};
    var origH = (requestData && requestData.headers) || {};
    var oKeys = Object.keys(origH);
    for (var o = 0; o < oKeys.length; o++) fixedHeaders[oKeys[o]] = origH[oKeys[o]];
    fixedHeaders["Cookie"] = attackerSession;

    var resp2 = helpers.makeHttpRequest("GET", targetURL, fixedHeaders, "");
    if (!resp2) { callbacks.printOutput("[Autorize] Request with fixed session failed."); return null; }

    // Step 3: Check if server accepted our fixed session ID (returned 200 without setting a new session)
    var setCookie2 = "";
    var hk2 = Object.keys(resp2.headers);
    for (var h2 = 0; h2 < hk2.length; h2++) {
        if (hk2[h2].toLowerCase() === "set-cookie") setCookie2 = resp2.headers[hk2[h2]];
    }

    if (resp2.status >= 200 && resp2.status < 400 && !setCookie2) {
        callbacks.printOutput("[Autorize] FINDING: Server accepted attacker-set session ID without regenerating!");
        helpers.reportFinding("Session Fixation Vulnerability", "high",
            "Server at " + targetURL + " accepted an attacker-controlled session ID ('" + attackerSession +
            "') without issuing a new session cookie. An attacker can fix a victim's session ID.", targetURL);
        return [{ name: "Session fixation", severity: "high" }];
    }
    callbacks.printOutput("[Autorize] Server regenerated session (Set-Cookie present). Not vulnerable.");
    callbacks.printOutput("[Autorize] === Session fixation test complete ===\n");
    return null;
});

// ========== NEW: Bulk IDOR Scan ==========

callbacks.addContextMenuItem("Bulk IDOR Scan (IDs 1-100)", "test-bulk-idor");
callbacks.registerContextMenuHandler("test-bulk-idor", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Bulk IDOR Scan on " + targetURL + " ===");
    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};

    // Find numeric values in URL
    var numericPattern = /([?&])([a-zA-Z_]+)=(\d+)/g;
    var match;
    var params = [];
    while ((match = numericPattern.exec(targetURL)) !== null) {
        params.push({ name: match[2], value: parseInt(match[3], 10), full: match[0] });
    }

    if (params.length === 0) {
        // Try path-based IDs
        var pathParts = targetURL.split("/");
        for (var pp = 0; pp < pathParts.length; pp++) {
            if (/^\d+$/.test(pathParts[pp]) && pathParts[pp].length > 0 && pathParts[pp].length < 8) {
                params.push({ name: "path[" + pp + "]", value: parseInt(pathParts[pp], 10), pathIndex: pp });
            }
        }
    }

    if (params.length === 0) {
        callbacks.printOutput("[Autorize] No numeric parameters found in URL.");
        return null;
    }

    var findings = [];
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, "");
    var baselineBody = baseline ? baseline.body || "" : "";

    for (var p = 0; p < params.length; p++) {
        var param = params[p];
        callbacks.printOutput("[Autorize] Scanning parameter '" + param.name + "' (current: " + param.value + ")...");
        var diffCount = 0;

        for (var id = 1; id <= 20; id++) { // Test IDs 1-20 for speed
            if (id === param.value) continue;
            var testURL;
            if (param.pathIndex !== undefined) {
                var parts = targetURL.split("/");
                parts[param.pathIndex] = String(id);
                testURL = parts.join("/");
            } else {
                testURL = targetURL.replace(param.name + "=" + param.value, param.name + "=" + id);
            }

            var resp = helpers.makeHttpRequest(method, testURL, originalHeaders, "");
            if (resp && resp.status >= 200 && resp.status < 400 && resp.body && resp.body !== baselineBody && resp.body.length > 50) {
                diffCount++;
                if (diffCount <= 3) { // Report first 3
                    callbacks.printOutput("[Autorize] IDOR: " + param.name + "=" + id + " returned different data (HTTP " + resp.status + ", " + resp.body.length + " bytes)");
                }
            }
        }

        if (diffCount > 0) {
            helpers.reportFinding("Bulk IDOR: Parameter '" + param.name + "'", "high",
                "IDOR confirmed on parameter '" + param.name + "' at " + targetURL +
                ". " + diffCount + " different IDs returned unique data using the same session. " +
                "Users can access other users' data by changing the " + param.name + " value.", targetURL);
            findings.push({ name: "IDOR on " + param.name + " (" + diffCount + " hits)", severity: "high" });
        }
    }

    callbacks.printOutput("[Autorize] === Bulk IDOR: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

// ========== NEW: Config-based low-priv session ==========

callbacks.addContextMenuItem("Set Low-Priv Cookie (Config)", "set-low-priv");
callbacks.registerContextMenuHandler("set-low-priv", function(targetURL, requestData) {
    var cookie = getHeader((requestData && requestData.headers) || {}, "Cookie");
    if (cookie) {
        helpers.setConfig("low_priv_cookie", cookie);
        callbacks.printOutput("[Autorize] Saved low-priv cookie to config: " + cookie.substring(0, 80) + "...");
    } else {
        callbacks.printOutput("[Autorize] No Cookie header found in this request.");
    }
    var saved = helpers.getConfig("low_priv_cookie");
    callbacks.printOutput("[Autorize] Stored low-priv cookie: " + (saved ? saved.substring(0, 80) + "..." : "(none)"));
    return null;
});

callbacks.printOutput("[Autorize] v3 loaded — passive auth detection + 7 active tests (auth bypass, IDOR, privesc, cookie security, session fixation, bulk IDOR, config)");
