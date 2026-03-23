// Auth Analyzer — Authentication mechanism analysis
// Detects login forms, OAuth redirects, JWT usage, API key parameters,
// session cookie attributes, and CSRF token presence.

registerExtenderCallbacks({
    extensionName: "Auth Analyzer",
    extensionDescription: "Analyzes authentication mechanisms: login forms, OAuth, JWT, API keys, session cookies, CSRF tokens",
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

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var body = resp.body || "";
        var bodyLower = body.toLowerCase();
        var contentType = (getHeader(resp.headers, "Content-Type") || "").toLowerCase();
        var issues = [];

        // Detect login forms in HTML responses
        if (contentType.indexOf("html") !== -1 && body.length > 100) {
            var loginKey = host + ":login_form:" + path;
            if (!seenFindings[loginKey]) {
                var hasPasswordField = bodyLower.indexOf("type=\"password\"") !== -1 || bodyLower.indexOf("type='password'") !== -1;
                var hasLoginAction = bodyLower.indexOf("action=") !== -1 && (bodyLower.indexOf("login") !== -1 || bodyLower.indexOf("signin") !== -1 || bodyLower.indexOf("authenticate") !== -1);

                if (hasPasswordField) {
                    seenFindings[loginKey] = true;
                    var formDetails = "Password field detected";

                    // Check for CSRF token in form
                    var hasCsrf = bodyLower.indexOf("csrf") !== -1 || bodyLower.indexOf("_token") !== -1 || bodyLower.indexOf("authenticity_token") !== -1 || bodyLower.indexOf("__requestverificationtoken") !== -1;
                    var csrfStatus = hasCsrf ? "CSRF token present" : "NO CSRF token detected";

                    // Check for autocomplete
                    var hasAutocompleteOff = bodyLower.indexOf("autocomplete=\"off\"") !== -1 || bodyLower.indexOf("autocomplete='off'") !== -1;

                    issues.push({
                        name: "Login Form Detected: " + path,
                        detail: "A login form was detected at " + url + ".\n\n" +
                            "- " + formDetails + "\n" +
                            "- " + csrfStatus + "\n" +
                            "- Autocomplete disabled: " + (hasAutocompleteOff ? "Yes" : "No") + "\n\n" +
                            "Test for: brute force protection, account lockout, credential stuffing, default credentials.",
                        severity: hasCsrf ? "info" : "medium",
                        confidence: "certain",
                        remediation: hasCsrf ? "Review login form for rate limiting and account lockout mechanisms." : "Add CSRF protection to the login form. Implement rate limiting and account lockout.",
                        url: url
                    });
                }
            }

            // Check for CSRF tokens in non-login forms
            if (!seenFindings[host + ":csrf_check:" + path]) {
                var formMatch = bodyLower.indexOf("<form") !== -1;
                if (formMatch) {
                    var hasCsrfToken = bodyLower.indexOf("csrf") !== -1 || bodyLower.indexOf("_token") !== -1 || bodyLower.indexOf("authenticity_token") !== -1;
                    if (!hasCsrfToken && (bodyLower.indexOf("method=\"post\"") !== -1 || bodyLower.indexOf("method='post'") !== -1)) {
                        seenFindings[host + ":csrf_check:" + path] = true;
                        issues.push({
                            name: "POST Form Without CSRF Token: " + path,
                            detail: "A POST form at " + url + " does not appear to include a CSRF token. This may be vulnerable to Cross-Site Request Forgery.",
                            severity: "medium",
                            confidence: "tentative",
                            remediation: "Add CSRF token protection to all state-changing forms. Use the Synchronizer Token Pattern or Double Submit Cookie pattern.",
                            url: url
                        });
                    }
                }
            }
        }

        // Detect OAuth redirects
        var urlLower = url.toLowerCase();
        if (urlLower.indexOf("oauth") !== -1 || urlLower.indexOf("authorize") !== -1 || urlLower.indexOf("callback") !== -1) {
            var oauthKey = host + ":oauth";
            if (!seenFindings[oauthKey]) {
                var oauthIndicators = [];
                if (urlLower.indexOf("client_id") !== -1) oauthIndicators.push("client_id in URL");
                if (urlLower.indexOf("redirect_uri") !== -1) oauthIndicators.push("redirect_uri in URL");
                if (urlLower.indexOf("response_type") !== -1) oauthIndicators.push("response_type in URL");
                if (urlLower.indexOf("scope") !== -1) oauthIndicators.push("scope in URL");
                if (urlLower.indexOf("state") !== -1) oauthIndicators.push("state parameter present");

                if (oauthIndicators.length >= 2) {
                    seenFindings[oauthKey] = true;
                    var hasState = urlLower.indexOf("state=") !== -1;
                    issues.push({
                        name: "OAuth Flow Detected on " + host,
                        detail: "OAuth authorization flow detected at " + url + ".\n\nIndicators: " + oauthIndicators.join(", ") + "\n" +
                            "State parameter: " + (hasState ? "Present" : "MISSING — vulnerable to CSRF") + "\n\n" +
                            "Test for: open redirect via redirect_uri, scope escalation, state fixation, token leakage in referrer.",
                        severity: hasState ? "info" : "medium",
                        confidence: "certain",
                        remediation: hasState ? "Review OAuth implementation for redirect_uri validation and scope restrictions." : "Add state parameter to prevent CSRF attacks on OAuth flow.",
                        url: url
                    });
                }
            }
        }

        // Detect JWT in responses
        if (body.length > 50) {
            var jwtKey = host + ":jwt:" + path;
            if (!seenFindings[jwtKey]) {
                var jwtPattern = /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+/g;
                var jwtMatch = jwtPattern.exec(body);
                if (jwtMatch) {
                    seenFindings[jwtKey] = true;
                    var token = jwtMatch[0];
                    // Try to decode header to check algorithm
                    var headerPart = token.split(".")[0];
                    var algInfo = "unknown";
                    try {
                        var decoded = helpers.base64Decode(headerPart.replace(/-/g, "+").replace(/_/g, "/"));
                        var headerObj = JSON.parse(decoded);
                        if (headerObj.alg) algInfo = headerObj.alg;
                    } catch (e) {
                        // Decode failed, skip
                    }

                    var severity = "info";
                    if (algInfo === "none" || algInfo === "HS256") severity = "medium";

                    issues.push({
                        name: "JWT Token in Response: " + path,
                        detail: "A JWT token was found in the response at " + url + ".\n\n" +
                            "Algorithm: " + algInfo + "\n" +
                            "Token (first 80 chars): " + token.substring(0, 80) + "...\n\n" +
                            "Test for: algorithm confusion (none/HS256), weak signing keys, token replay, missing expiration.",
                        severity: severity,
                        confidence: "certain",
                        remediation: "Ensure JWT uses strong algorithms (RS256/ES256). Validate expiration, audience, and issuer claims. Never accept 'none' algorithm.",
                        url: url
                    });
                }
            }
        }

        // Detect API key in URL parameters
        var apiKeyPatterns = ["api_key", "apikey", "api-key", "x-api-key", "app_key", "appkey", "access_key", "secret_key"];
        for (var ak = 0; ak < apiKeyPatterns.length; ak++) {
            if (urlLower.indexOf(apiKeyPatterns[ak] + "=") !== -1) {
                var akKey = host + ":apikey_url:" + apiKeyPatterns[ak];
                if (!seenFindings[akKey]) {
                    seenFindings[akKey] = true;
                    issues.push({
                        name: "API Key in URL: " + apiKeyPatterns[ak],
                        detail: "API key parameter '" + apiKeyPatterns[ak] + "' found in URL at " + url + ". API keys in URLs are logged by proxies, servers, and browser history.",
                        severity: "medium",
                        confidence: "certain",
                        remediation: "Move API keys from URL parameters to request headers (e.g., X-API-Key or Authorization header).",
                        url: url
                    });
                }
                break;
            }
        }

        // Analyze Set-Cookie security attributes
        if (resp.headers) {
            var setCookie = getHeader(resp.headers, "Set-Cookie");
            if (setCookie) {
                var cookieLower = setCookie.toLowerCase();
                var sessionNames = ["session", "sid", "phpsessid", "jsessionid", "asp.net_sessionid", "auth", "token"];
                var isSessionCookie = false;
                for (var sn = 0; sn < sessionNames.length; sn++) {
                    if (cookieLower.indexOf(sessionNames[sn]) !== -1) {
                        isSessionCookie = true;
                        break;
                    }
                }

                if (isSessionCookie) {
                    var cookieAttrKey = host + ":cookie_attrs";
                    if (!seenFindings[cookieAttrKey]) {
                        seenFindings[cookieAttrKey] = true;
                        var missingAttrs = [];
                        if (cookieLower.indexOf("httponly") === -1) missingAttrs.push("HttpOnly");
                        if (cookieLower.indexOf("secure") === -1) missingAttrs.push("Secure");
                        if (cookieLower.indexOf("samesite") === -1) missingAttrs.push("SameSite");

                        if (missingAttrs.length > 0) {
                            issues.push({
                                name: "Session Cookie Missing Attributes: " + missingAttrs.join(", "),
                                detail: "Session cookie on " + host + " is missing security attributes: " + missingAttrs.join(", ") + ".\n\nSet-Cookie: " + setCookie.substring(0, 100),
                                severity: "medium",
                                confidence: "certain",
                                remediation: "Add missing security attributes (" + missingAttrs.join(", ") + ") to session cookies.",
                                url: url
                            });
                        }
                    }
                }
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

        if (issues.length > 0) {
            callbacks.printOutput("[Auth Analyzer] Found " + issues.length + " auth-related finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Analyze Authentication Controls", "scan");
callbacks.addContextMenuItem("Check Session Security", "test-session");
callbacks.addContextMenuItem("Detect CSRF Token Usage", "test-csrf");
callbacks.printOutput("[Auth Analyzer] Extension loaded — analyzing authentication mechanisms and session security");
