// Autorize — Authorization pattern detection + active bypass testing
// Passive: Identifies Bearer/cookie-based auth, admin/privileged endpoints,
// IDOR-susceptible parameters, JWT in cookies, predictable session IDs,
// session cookies without Secure/HttpOnly/SameSite flags.
// Active: Tests authorization bypass, IDOR enumeration, privilege escalation,
// cookie security, session fixation, bulk IDOR scan, low-priv config.

registerExtenderCallbacks({
    extensionName: "Autorize",
    extensionDescription: "Auth bypass, IDOR, privesc, cookie security, session fixation, bulk IDOR, low-priv config",
    extensionVersion: "3.1.0",
    extensionAuthor: "Pry"
});

var seenFindings = {};
var jwtPattern = /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]*/g;

function getHeader(headers, name) {
    if (!headers) return null;
    var keys = Object.keys(headers);
    var lower = name.toLowerCase();
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lower) return headers[keys[i]];
    }
    return null;
}

function copyObj(src) {
    if (!src) return {};
    var out = {};
    var keys = Object.keys(src);
    for (var i = 0; i < keys.length; i++) out[keys[i]] = src[keys[i]];
    return out;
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

var sessionIndicators = ["session", "sid", "jsessionid", "phpsessid", "asp.net_sessionid", "auth", "token", "jwt"];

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
        if (eqIdx > 0) params.push(pairs[i].substring(0, eqIdx).toLowerCase());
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
        if (eqIdx > 0) params.push({ name: pairs[i].substring(0, eqIdx), value: pairs[i].substring(eqIdx + 1) });
    }
    return params;
}

function rebuildUrl(url, params) {
    var qIdx = url.indexOf("?");
    var base = qIdx !== -1 ? url.substring(0, qIdx) : url;
    if (params.length === 0) return base;
    var pairs = [];
    for (var i = 0; i < params.length; i++) pairs.push(params[i].name + "=" + params[i].value);
    return base + "?" + pairs.join("&");
}

function isSessionPredictable(value) {
    if (!value || value.length < 4) return false;
    if (/^[0-9]+$/.test(value) && value.length < 12) return true;
    if (value.length < 16) return true;
    return false;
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
                callbacks.printOutput("[Autorize] Auth mechanism detected on " + host + ": " + authType + " - capture and replay with different privilege levels");
            }
        }

        // Detect cookie-based auth
        var cookie = getHeader(req.headers, "Cookie");
        if (cookie) {
            var cookieLower = cookie.toLowerCase();
            for (var s = 0; s < sessionIndicators.length; s++) {
                if (cookieLower.indexOf(sessionIndicators[s]) !== -1) {
                    var cookieKey = host + ":session_cookie:" + sessionIndicators[s];
                    if (!seenFindings[cookieKey]) {
                        seenFindings[cookieKey] = true;
                        callbacks.printOutput("[Autorize] Session cookie pattern '" + sessionIndicators[s] + "' detected on " + host + " - test with different session values");
                    }
                    break;
                }
            }

            // Detect JWT in cookies
            jwtPattern.lastIndex = 0;
            if (jwtPattern.test(cookie)) {
                var jwtCookieKey = host + ":jwt_in_cookie";
                if (!seenFindings[jwtCookieKey]) {
                    seenFindings[jwtCookieKey] = true;
                    callbacks.printOutput("[Autorize] WARNING: JWT token detected in Cookie header for " + host + " - JWTs in cookies may be vulnerable to CSRF if SameSite is not set");
                }
            }

            // Detect predictable session IDs
            var cookiePairs = cookie.split(";");
            for (var cp = 0; cp < cookiePairs.length; cp++) {
                var pair = cookiePairs[cp].trim();
                var eqIdx = pair.indexOf("=");
                if (eqIdx <= 0) continue;
                var cName = pair.substring(0, eqIdx).trim();
                var cValue = pair.substring(eqIdx + 1).trim();
                var cNameLower = cName.toLowerCase();
                var isSession = false;
                for (var si = 0; si < sessionIndicators.length; si++) {
                    if (cNameLower.indexOf(sessionIndicators[si]) !== -1) { isSession = true; break; }
                }
                if (isSession && isSessionPredictable(cValue)) {
                    var predKey = host + ":predictable_session:" + cName;
                    if (!seenFindings[predKey]) {
                        seenFindings[predKey] = true;
                        callbacks.printOutput("[Autorize] WARNING: Potentially predictable session ID in cookie '" + cName + "' = '" + cValue + "' on " + host + " - low entropy or sequential pattern");
                    }
                }
            }
        }

        // Detect privileged/admin endpoints
        for (var p = 0; p < privilegedPaths.length; p++) {
            if (path.indexOf(privilegedPaths[p]) !== -1) {
                var privKey = host + ":priv:" + privilegedPaths[p];
                if (!seenFindings[privKey]) {
                    seenFindings[privKey] = true;
                    callbacks.printOutput("[Autorize] PRIVILEGED endpoint accessed: " + method + " " + url + " - test with low-privilege and unauthenticated sessions");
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
                        callbacks.printOutput("[Autorize] IDOR-susceptible parameter '" + queryParams[q] + "' at " + url + " - test with different user IDs");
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
                callbacks.printOutput("[Autorize] IDOR-susceptible path ID: /" + pathIds[pi].prev + "/" + pathIds[pi].value + " at " + url + " - test with other IDs");
            }
        }

        // Evict cache
        var fKeys = Object.keys(seenFindings);
        if (fKeys.length > 1000) {
            var removeCount = fKeys.length - 800;
            for (var r = 0; r < removeCount; r++) delete seenFindings[fKeys[r]];
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url).toLowerCase();

        for (var p = 0; p < privilegedPaths.length; p++) {
            if (path.indexOf(privilegedPaths[p]) !== -1 && resp.status === 200) {
                var successKey = host + ":priv_success:" + privilegedPaths[p];
                if (!seenFindings[successKey]) {
                    seenFindings[successKey] = true;
                    callbacks.printOutput("[Autorize] Privileged endpoint " + path + " returned 200 OK - verify authorization is enforced (try without auth headers)");
                }
                break;
            }
        }

        // Detect session cookies without Secure/HttpOnly/SameSite flags
        var setCookie = getHeader(resp.headers, "Set-Cookie");
        if (setCookie) {
            var scLower = setCookie.toLowerCase();
            // Extract cookie name
            var scName = setCookie.split("=")[0].trim();
            var scNameLower = scName.toLowerCase();
            var isSC = false;
            for (var si = 0; si < sessionIndicators.length; si++) {
                if (scNameLower.indexOf(sessionIndicators[si]) !== -1) { isSC = true; break; }
            }
            if (isSC) {
                if (scLower.indexOf("secure") === -1) {
                    var secKey = host + ":cookie_no_secure:" + scName;
                    if (!seenFindings[secKey]) {
                        seenFindings[secKey] = true;
                        callbacks.printOutput("[Autorize] WARNING: Session cookie '" + scName + "' on " + host + " lacks Secure flag - vulnerable to interception over HTTP");
                    }
                }
                if (scLower.indexOf("httponly") === -1) {
                    var httpKey = host + ":cookie_no_httponly:" + scName;
                    if (!seenFindings[httpKey]) {
                        seenFindings[httpKey] = true;
                        callbacks.printOutput("[Autorize] WARNING: Session cookie '" + scName + "' on " + host + " lacks HttpOnly flag - vulnerable to XSS theft");
                    }
                }
                if (scLower.indexOf("samesite") === -1 || scLower.indexOf("samesite=none") !== -1) {
                    var ssKey = host + ":cookie_no_samesite:" + scName;
                    if (!seenFindings[ssKey]) {
                        seenFindings[ssKey] = true;
                        callbacks.printOutput("[Autorize] WARNING: Session cookie '" + scName + "' on " + host + " has SameSite=None or missing - vulnerable to CSRF");
                    }
                }
            }
        }
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test Authorization Bypass", "test-auth-bypass");
callbacks.registerContextMenuHandler("test-auth-bypass", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Testing Authorization Bypass on " + targetURL + " ===");

    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";

    // Baseline
    callbacks.printOutput("[Autorize] Sending baseline request with original headers...");
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Autorize] ERROR: Could not reach target."); return null; }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Autorize] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // No-auth request
    var noAuthHeaders = stripAuthHeaders(originalHeaders);
    callbacks.printOutput("[Autorize] Sending request WITHOUT Authorization/Cookie headers...");
    var noAuthResp = helpers.makeHttpRequest(method, targetURL, noAuthHeaders, body);
    if (!noAuthResp || !noAuthResp.status) { callbacks.printOutput("[Autorize] ERROR: No-auth request failed."); return null; }
    var noAuthLen = noAuthResp.body ? noAuthResp.body.length : 0;
    callbacks.printOutput("[Autorize] No-auth: HTTP " + noAuthResp.status + " (" + noAuthLen + " bytes)");

    var findings = [];
    var sameStatus = baseline.status === noAuthResp.status;
    var lenDiff = Math.abs(baselineLen - noAuthLen);
    var similarBody = lenDiff < Math.max(50, baselineLen * 0.05);

    if (sameStatus && similarBody && baseline.status >= 200 && baseline.status < 400) {
        callbacks.printOutput("[Autorize] FINDING: Same status (" + baseline.status + ") and similar body - authorization bypass likely!");
        helpers.reportFinding("Authorization Bypass: Unauthenticated Access", "high",
            "Removing auth headers from " + method + " " + targetURL + " returned the same status (" +
            baseline.status + ") and similar response body (diff: " + lenDiff + " bytes).", targetURL);
        findings.push({ name: "Authorization Bypass", severity: "high", url: targetURL });
    } else if (sameStatus && baseline.status >= 200 && baseline.status < 400) {
        callbacks.printOutput("[Autorize] WARNING: Same status but different body size (baseline: " + baselineLen + ", no-auth: " + noAuthLen + ").");
        findings.push({ name: "Possible Partial Auth Bypass", severity: "medium", url: targetURL });
    } else {
        callbacks.printOutput("[Autorize] Auth enforced: baseline=" + baseline.status + " vs no-auth=" + noAuthResp.status);
    }

    // Low-priv cookie test (from config)
    var lowPrivCookie = null;
    try { lowPrivCookie = helpers.getConfig("low_priv_cookie"); } catch (e) {}
    if (lowPrivCookie) {
        callbacks.printOutput("[Autorize] Testing with low-privilege cookie...");
        var lowPrivHeaders = stripAuthHeaders(originalHeaders);
        lowPrivHeaders["Cookie"] = lowPrivCookie;
        var lowPrivResp = helpers.makeHttpRequest(method, targetURL, lowPrivHeaders, body);
        if (lowPrivResp && lowPrivResp.status) {
            var lowPrivLen = lowPrivResp.body ? lowPrivResp.body.length : 0;
            callbacks.printOutput("[Autorize] Low-priv: HTTP " + lowPrivResp.status + " (" + lowPrivLen + " bytes)");
            if (lowPrivResp.status === baseline.status && Math.abs(baselineLen - lowPrivLen) < Math.max(50, baselineLen * 0.05)) {
                callbacks.printOutput("[Autorize] FINDING: Low-privilege session gets same response as high-privilege!");
                helpers.reportFinding("Privilege Escalation: Low-Priv Access to High-Priv Resource", "high",
                    "Using a low-privilege session on " + method + " " + targetURL + " returned the same status and similar body as high-privilege.", targetURL);
                findings.push({ name: "Low-priv escalation", severity: "high", url: targetURL });
            }
        }
    } else {
        callbacks.printOutput("[Autorize] No low-priv cookie configured. Use 'Set Low-Priv Cookie' to configure.");
    }

    // Empty auth header
    var emptyAuthHeaders = copyObj(noAuthHeaders);
    emptyAuthHeaders["Authorization"] = "";
    callbacks.printOutput("[Autorize] Testing with empty Authorization header...");
    var emptyAuthResp = helpers.makeHttpRequest(method, targetURL, emptyAuthHeaders, body);
    if (emptyAuthResp && emptyAuthResp.status >= 200 && emptyAuthResp.status < 400 && emptyAuthResp.status === baseline.status) {
        var emptyLen = emptyAuthResp.body ? emptyAuthResp.body.length : 0;
        if (Math.abs(baselineLen - emptyLen) < Math.max(50, baselineLen * 0.05)) {
            callbacks.printOutput("[Autorize] FINDING: Empty Authorization header accepted!");
            helpers.reportFinding("Authorization Bypass: Empty Auth Header", "high",
                "Sending an empty Authorization header to " + targetURL + " returned status " + emptyAuthResp.status + " with similar body.", targetURL);
            findings.push({ name: "Empty Auth Header Bypass", severity: "high", url: targetURL });
        }
    }

    callbacks.printOutput("[Autorize] === Authorization bypass test complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Detect IDOR Parameters", "test-idor");
callbacks.registerContextMenuHandler("test-idor", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Detecting IDOR Parameters at " + targetURL + " ===");

    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline || !baseline.status) { callbacks.printOutput("[Autorize] ERROR: Could not reach target."); return null; }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Autorize] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Test query params
    var params = parseQueryParams(targetURL);
    for (var i = 0; i < params.length; i++) {
        var paramLower = params[i].name.toLowerCase();
        var isIdParam = false;
        for (var id = 0; id < idorParams.length; id++) {
            if (paramLower === idorParams[id]) { isIdParam = true; break; }
        }
        if (!isIdParam && /^[0-9]+$/.test(params[i].value)) isIdParam = true;
        if (!isIdParam) continue;

        var origValue = params[i].value;
        callbacks.printOutput("[Autorize] Testing IDOR on param '" + params[i].name + "' (value: " + origValue + ")");

        if (/^[0-9]+$/.test(origValue)) {
            var numVal = parseInt(origValue, 10);
            var testValues = [numVal + 1, numVal - 1, numVal + 100, 1, 0];
            for (var t = 0; t < testValues.length; t++) {
                if (testValues[t] < 0 || testValues[t] === numVal) continue;
                var modParams = [];
                for (var mp = 0; mp < params.length; mp++) {
                    if (mp === i) modParams.push({ name: params[mp].name, value: String(testValues[t]) });
                    else modParams.push({ name: params[mp].name, value: params[mp].value });
                }
                var modUrl = rebuildUrl(targetURL, modParams);
                var resp = helpers.makeHttpRequest(method, modUrl, originalHeaders, body);
                if (resp && resp.status >= 200 && resp.status < 400) {
                    var respLen = resp.body ? resp.body.length : 0;
                    if (respLen > 0 && resp.body !== baseline.body) {
                        callbacks.printOutput("[Autorize] FINDING: Different data for " + params[i].name + "=" + testValues[t]);
                        helpers.reportFinding("IDOR: Parameter '" + params[i].name + "' Returns Other Users Data", "high",
                            "Changing " + params[i].name + " from " + origValue + " to " + testValues[t] + " returned different data.", targetURL);
                        findings.push({ name: "IDOR on " + params[i].name, severity: "high", url: modUrl });
                        break;
                    }
                }
            }
        }
    }

    // Test path IDs
    var path = getPath(targetURL);
    var pathIds = extractPathIds(path);
    for (var pi = 0; pi < pathIds.length; pi++) {
        var segments = path.split("/");
        var origId = pathIds[pi].value;
        if (!/^[0-9]+$/.test(origId)) continue;
        callbacks.printOutput("[Autorize] Testing IDOR on path /" + pathIds[pi].prev + "/" + origId);
        var numId = parseInt(origId, 10);
        var pathTestValues = [numId + 1, numId - 1, 1];
        for (var pt = 0; pt < pathTestValues.length; pt++) {
            if (pathTestValues[pt] < 0 || pathTestValues[pt] === numId) continue;
            var newSegments = segments.slice();
            newSegments[pathIds[pi].index] = String(pathTestValues[pt]);
            var newUrl = getBaseUrl(targetURL) + newSegments.join("/");
            var qIdx = targetURL.indexOf("?");
            if (qIdx !== -1) newUrl += targetURL.substring(qIdx);
            var pathResp = helpers.makeHttpRequest(method, newUrl, originalHeaders, body);
            if (pathResp && pathResp.status >= 200 && pathResp.status < 400 && pathResp.body && pathResp.body !== baseline.body) {
                callbacks.printOutput("[Autorize] FINDING: Different data at /" + pathIds[pi].prev + "/" + pathTestValues[pt]);
                helpers.reportFinding("IDOR: Path /" + pathIds[pi].prev + "/{id}", "high",
                    "Changing path ID from " + origId + " to " + pathTestValues[pt] + " returned different data.", newUrl);
                findings.push({ name: "IDOR on path /" + pathIds[pi].prev + "/{id}", severity: "high", url: newUrl });
                break;
            }
        }
    }

    callbacks.printOutput("[Autorize] === IDOR detection complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Check Privilege Escalation", "test-privesc");
callbacks.registerContextMenuHandler("test-privesc", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Checking Privilege Escalation from " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) || {};
    var baseUrl = getBaseUrl(targetURL);
    if (!baseUrl) { callbacks.printOutput("[Autorize] ERROR: Could not determine base URL."); return null; }
    var findings = [];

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

    callbacks.printOutput("[Autorize] Testing " + adminPaths.length + " admin paths on " + baseUrl);

    for (var i = 0; i < adminPaths.length; i++) {
        var testUrl = baseUrl + adminPaths[i];
        var resp = helpers.makeHttpRequest("GET", testUrl, originalHeaders, "");
        if (!resp) continue;
        if (resp.status >= 200 && resp.status < 400) {
            var bodyLen = resp.body ? resp.body.length : 0;
            if (bodyLen < 50) continue;
            callbacks.printOutput("[Autorize] FINDING: " + adminPaths[i] + " returned HTTP " + resp.status + " (" + bodyLen + " bytes)");
            helpers.reportFinding("Privilege Escalation: Admin Path " + adminPaths[i], "high",
                "Admin path " + testUrl + " returned HTTP " + resp.status + " with " + bodyLen + " bytes.", testUrl);
            findings.push({ name: "Admin path: " + adminPaths[i], severity: "high", url: testUrl });
        } else if (resp.status === 403 || resp.status === 401) {
            callbacks.printOutput("[Autorize] " + adminPaths[i] + " restricted (HTTP " + resp.status + ")");
        }
    }

    callbacks.printOutput("[Autorize] === Privilege escalation check complete: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Analyze Cookie Security", "test-cookie-security");
callbacks.registerContextMenuHandler("test-cookie-security", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Cookie Security Analysis on " + targetURL + " ===");
    var resp = helpers.makeHttpRequest("GET", targetURL, (requestData && requestData.headers) || {}, "");
    if (!resp || !resp.headers) { callbacks.printOutput("[Autorize] No response."); return null; }

    // Find Set-Cookie header
    var setCookie = "";
    var hKeys = Object.keys(resp.headers);
    for (var h = 0; h < hKeys.length; h++) {
        if (hKeys[h].toLowerCase() === "set-cookie") setCookie = resp.headers[hKeys[h]];
    }
    if (!setCookie) { callbacks.printOutput("[Autorize] No Set-Cookie headers found."); return null; }

    var findings = [];
    // Split multiple cookies (comma-separated, but avoid splitting on date commas)
    var cookies = setCookie.split(/,(?=\s*[a-zA-Z_]+=)/);

    for (var c = 0; c < cookies.length; c++) {
        var raw = cookies[c].trim();
        var name = raw.split("=")[0].trim();
        var lower = raw.toLowerCase();
        var issues = [];

        if (lower.indexOf("secure") === -1) issues.push("missing Secure flag");
        if (lower.indexOf("httponly") === -1) issues.push("missing HttpOnly flag");
        if (lower.indexOf("samesite") === -1) issues.push("missing SameSite attribute");
        else if (lower.indexOf("samesite=none") !== -1) {
            issues.push("SameSite=None (cross-site allowed)");
            if (lower.indexOf("secure") === -1) issues.push("SameSite=None WITHOUT Secure - browser may reject");
        }
        // Check domain scope
        var domainMatch = /domain=([^;,]+)/i.exec(raw);
        if (domainMatch && domainMatch[1].trim().indexOf(".") === 0) {
            issues.push("Domain=" + domainMatch[1].trim() + " - shared with all subdomains");
        }

        if (issues.length > 0) {
            callbacks.printOutput("[Autorize] Cookie '" + name + "': " + issues.join(", "));
            // Session cookies with issues are higher severity
            var nameLower = name.toLowerCase();
            var severity = "low";
            for (var sw = 0; sw < sessionIndicators.length; sw++) {
                if (nameLower.indexOf(sessionIndicators[sw]) !== -1) {
                    severity = (lower.indexOf("secure") === -1 || lower.indexOf("httponly") === -1) ? "high" : "medium";
                    break;
                }
            }
            if (severity === "low" && (lower.indexOf("secure") === -1 || lower.indexOf("httponly") === -1)) severity = "medium";

            helpers.reportFinding("Insecure Cookie: " + name, severity,
                "Cookie '" + name + "' at " + targetURL + " has security issues: " + issues.join(", ") +
                ". Raw: " + raw.substring(0, 200), targetURL);
            findings.push({ name: "Cookie " + name + ": " + issues.join(", "), severity: severity });
        } else {
            callbacks.printOutput("[Autorize] Cookie '" + name + "': OK (Secure, HttpOnly, SameSite set)");
        }
    }
    callbacks.printOutput("[Autorize] === Cookie analysis: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Test Session Fixation", "test-session-fixation");
callbacks.registerContextMenuHandler("test-session-fixation", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Testing Session Fixation on " + targetURL + " ===");

    // Get a fresh session
    var resp1 = helpers.makeHttpRequest("GET", targetURL, {}, "");
    if (!resp1 || !resp1.headers) { callbacks.printOutput("[Autorize] No response."); return null; }

    var setCookie1 = "";
    var hk1 = Object.keys(resp1.headers);
    for (var h1 = 0; h1 < hk1.length; h1++) {
        if (hk1[h1].toLowerCase() === "set-cookie") setCookie1 = resp1.headers[hk1[h1]];
    }
    if (!setCookie1) { callbacks.printOutput("[Autorize] No session cookie set."); return null; }

    var sessionCookie = setCookie1.split(";")[0].trim();
    var cookieName = sessionCookie.split("=")[0];
    callbacks.printOutput("[Autorize] Session cookie: " + cookieName);

    // Set attacker-controlled session ID
    var attackerSession = cookieName + "=attacker-fixed-session-" + Date.now();
    var fixedHeaders = copyObj((requestData && requestData.headers) || {});
    fixedHeaders["Cookie"] = attackerSession;

    var resp2 = helpers.makeHttpRequest("GET", targetURL, fixedHeaders, "");
    if (!resp2) { callbacks.printOutput("[Autorize] Request with fixed session failed."); return null; }

    // Check if server regenerated session
    var setCookie2 = "";
    var hk2 = Object.keys(resp2.headers);
    for (var h2 = 0; h2 < hk2.length; h2++) {
        if (hk2[h2].toLowerCase() === "set-cookie") setCookie2 = resp2.headers[hk2[h2]];
    }

    if (resp2.status >= 200 && resp2.status < 400) {
        if (!setCookie2) {
            callbacks.printOutput("[Autorize] FINDING: Server accepted attacker-set session ID without regenerating!");
            helpers.reportFinding("Session Fixation Vulnerability", "high",
                "Server at " + targetURL + " accepted an attacker-controlled session ID ('" + attackerSession +
                "') without issuing a new session cookie.", targetURL);
            return [{ name: "Session fixation", severity: "high" }];
        }
        // Check if the new cookie is actually different
        var newValue = setCookie2.split(";")[0].trim();
        if (newValue.indexOf("attacker-fixed-session") !== -1) {
            callbacks.printOutput("[Autorize] FINDING: Server echoed back the attacker's session ID!");
            helpers.reportFinding("Session Fixation: Server Accepted Fixed ID", "high",
                "Server at " + targetURL + " echoed back the attacker's fixed session ID in Set-Cookie.", targetURL);
            return [{ name: "Session fixation (echoed)", severity: "high" }];
        }
        callbacks.printOutput("[Autorize] Good: Server regenerated session (Set-Cookie present with new value).");
    }

    callbacks.printOutput("[Autorize] === Session fixation test complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Bulk IDOR Scan (IDs 1-100)", "test-bulk-idor");
callbacks.registerContextMenuHandler("test-bulk-idor", function(targetURL, requestData) {
    callbacks.printOutput("\n[Autorize] === Bulk IDOR Scan on " + targetURL + " ===");
    var method = (requestData && requestData.method) || "GET";
    var originalHeaders = (requestData && requestData.headers) || {};
    var body = (requestData && requestData.body) || "";
    var findings = [];

    // Baseline
    var baseline = helpers.makeHttpRequest(method, targetURL, originalHeaders, body);
    if (!baseline) { callbacks.printOutput("[Autorize] ERROR: No baseline."); return null; }
    var baselineBody = baseline.body || "";
    var baselineLen = baselineBody.length;
    callbacks.printOutput("[Autorize] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    // Find numeric parameters in URL
    var params = parseQueryParams(targetURL);
    var numericParams = [];
    for (var i = 0; i < params.length; i++) {
        if (/^[0-9]+$/.test(params[i].value)) numericParams.push(i);
    }

    // Also check path IDs
    var path = getPath(targetURL);
    var pathIds = extractPathIds(path);

    if (numericParams.length === 0 && pathIds.length === 0) {
        callbacks.printOutput("[Autorize] No numeric parameters or path IDs found to enumerate.");
        return null;
    }

    // Enumerate query params (IDs 1-100)
    for (var pi = 0; pi < numericParams.length; pi++) {
        var paramIdx = numericParams[pi];
        var paramName = params[paramIdx].name;
        var origValue = params[paramIdx].value;
        callbacks.printOutput("[Autorize] Enumerating " + paramName + " from 1 to 100...");
        var diffCount = 0;
        var successCount = 0;

        for (var id = 1; id <= 100; id++) {
            if (String(id) === origValue) continue;
            var modParams = [];
            for (var mp = 0; mp < params.length; mp++) {
                if (mp === paramIdx) modParams.push({ name: params[mp].name, value: String(id) });
                else modParams.push({ name: params[mp].name, value: params[mp].value });
            }
            var modUrl = rebuildUrl(targetURL, modParams);
            var resp = helpers.makeHttpRequest(method, modUrl, originalHeaders, body);
            if (!resp) continue;
            if (resp.status >= 200 && resp.status < 400) {
                successCount++;
                if (resp.body && resp.body !== baselineBody && resp.body.length > 10) {
                    diffCount++;
                    if (diffCount <= 5) callbacks.printOutput("[Autorize] ID " + id + ": HTTP " + resp.status + " (" + resp.body.length + " bytes) - DIFFERENT DATA");
                }
            }
        }

        if (diffCount > 0) {
            callbacks.printOutput("[Autorize] FINDING: " + diffCount + " IDs returned different data for param '" + paramName + "'!");
            helpers.reportFinding("Bulk IDOR: Parameter '" + paramName + "' Exposes " + diffCount + " Records", "high",
                "Enumerating " + paramName + " from 1-100 returned different data for " + diffCount + " IDs. " +
                "Successful responses: " + successCount + ".", targetURL);
            findings.push({ name: "Bulk IDOR: " + paramName + " (" + diffCount + " hits)", severity: "high" });
        }
    }

    // Enumerate path IDs (1-100)
    for (var pii = 0; pii < pathIds.length; pii++) {
        var segments = path.split("/");
        var origPathId = pathIds[pii].value;
        if (!/^[0-9]+$/.test(origPathId)) continue;
        var prevSeg = pathIds[pii].prev;
        callbacks.printOutput("[Autorize] Enumerating path /" + prevSeg + "/{id} from 1 to 100...");
        var pathDiffCount = 0;
        var pathSuccessCount = 0;

        for (var pid = 1; pid <= 100; pid++) {
            if (String(pid) === origPathId) continue;
            var newSegs = segments.slice();
            newSegs[pathIds[pii].index] = String(pid);
            var newUrl = getBaseUrl(targetURL) + newSegs.join("/");
            var qIdx = targetURL.indexOf("?");
            if (qIdx !== -1) newUrl += targetURL.substring(qIdx);
            var pathResp = helpers.makeHttpRequest(method, newUrl, originalHeaders, body);
            if (!pathResp) continue;
            if (pathResp.status >= 200 && pathResp.status < 400) {
                pathSuccessCount++;
                if (pathResp.body && pathResp.body !== baselineBody && pathResp.body.length > 10) {
                    pathDiffCount++;
                    if (pathDiffCount <= 5) callbacks.printOutput("[Autorize] Path ID " + pid + ": DIFFERENT DATA");
                }
            }
        }

        if (pathDiffCount > 0) {
            callbacks.printOutput("[Autorize] FINDING: " + pathDiffCount + " path IDs returned different data for /" + prevSeg + "/{id}!");
            helpers.reportFinding("Bulk IDOR: Path /" + prevSeg + "/{id} Exposes " + pathDiffCount + " Records", "high",
                "Enumerating path IDs 1-100 returned different data for " + pathDiffCount + " IDs.", targetURL);
            findings.push({ name: "Bulk IDOR: /" + prevSeg + "/{id} (" + pathDiffCount + " hits)", severity: "high" });
        }
    }

    callbacks.printOutput("[Autorize] === Bulk IDOR: " + findings.length + " finding(s) ===\n");
    return findings.length > 0 ? findings : null;
});

callbacks.addContextMenuItem("Set Low-Priv Cookie (Config)", "set-low-priv");
callbacks.registerContextMenuHandler("set-low-priv", function(targetURL, requestData) {
    var cookie = getHeader((requestData && requestData.headers) || {}, "Cookie");
    if (cookie) {
        helpers.setConfig("low_priv_cookie", cookie);
        callbacks.printOutput("[Autorize] Saved low-priv cookie to config: " + cookie.substring(0, 80) + (cookie.length > 80 ? "..." : ""));
    } else {
        callbacks.printOutput("[Autorize] No Cookie header found in this request.");
    }
    var saved = null;
    try { saved = helpers.getConfig("low_priv_cookie"); } catch (e) {}
    callbacks.printOutput("[Autorize] Stored low-priv cookie: " + (saved ? saved.substring(0, 80) + "..." : "(none)"));
    return null;
});

callbacks.printOutput("[Autorize] v3.1 loaded — passive auth detection + 7 active tests (auth bypass, IDOR, privesc, cookie security, session fixation, bulk IDOR, low-priv config)");
