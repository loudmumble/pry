// Auth Analyzer — Authentication mechanism analysis and active session testing
// Passive: Detects login forms, OAuth redirects, JWT usage, API key params, session cookies, CSRF tokens.
// Active: Check session security, analyze auth controls, detect CSRF tokens.

registerExtenderCallbacks({
    extensionName: "Auth Analyzer",
    extensionDescription: "Analyzes authentication mechanisms and actively tests session security, cookie attributes, and CSRF protection",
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

                if (hasPasswordField) {
                    seenFindings[loginKey] = true;
                    var hasCsrf = bodyLower.indexOf("csrf") !== -1 || bodyLower.indexOf("_token") !== -1 || bodyLower.indexOf("authenticity_token") !== -1 || bodyLower.indexOf("__requestverificationtoken") !== -1;
                    var csrfStatus = hasCsrf ? "CSRF token present" : "NO CSRF token detected";
                    var hasAutocompleteOff = bodyLower.indexOf("autocomplete=\"off\"") !== -1 || bodyLower.indexOf("autocomplete='off'") !== -1;

                    issues.push({
                        name: "Login Form Detected: " + path,
                        detail: "A login form was detected at " + url + ".\n\n" +
                            "- Password field detected\n" +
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
                            remediation: "Add CSRF token protection to all state-changing forms.",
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
                if (urlLower.indexOf("client_id") !== -1) oauthIndicators.push("client_id");
                if (urlLower.indexOf("redirect_uri") !== -1) oauthIndicators.push("redirect_uri");
                if (urlLower.indexOf("response_type") !== -1) oauthIndicators.push("response_type");
                if (urlLower.indexOf("scope") !== -1) oauthIndicators.push("scope");

                if (oauthIndicators.length >= 2) {
                    seenFindings[oauthKey] = true;
                    var hasState = urlLower.indexOf("state=") !== -1;
                    issues.push({
                        name: "OAuth Flow Detected on " + host,
                        detail: "OAuth authorization flow detected at " + url + ".\nIndicators: " + oauthIndicators.join(", ") +
                            "\nState parameter: " + (hasState ? "Present" : "MISSING"),
                        severity: hasState ? "info" : "medium",
                        confidence: "certain",
                        remediation: hasState ? "Review OAuth implementation for redirect_uri validation." : "Add state parameter to prevent CSRF on OAuth flow.",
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
                    var algInfo = "unknown";
                    try {
                        var decoded = helpers.base64Decode(token.split(".")[0].replace(/-/g, "+").replace(/_/g, "/"));
                        var headerObj = JSON.parse(decoded);
                        if (headerObj.alg) algInfo = headerObj.alg;
                    } catch (e) { }

                    var severity = "info";
                    if (algInfo === "none" || algInfo === "HS256") severity = "medium";

                    issues.push({
                        name: "JWT Token in Response: " + path,
                        detail: "JWT found at " + url + ". Algorithm: " + algInfo + ". Token: " + token.substring(0, 80) + "...",
                        severity: severity,
                        confidence: "certain",
                        remediation: "Ensure JWT uses strong algorithms (RS256/ES256). Validate expiration, audience, and issuer.",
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
                        detail: "API key parameter '" + apiKeyPatterns[ak] + "' found in URL at " + url + ". API keys in URLs are logged by proxies and browser history.",
                        severity: "medium",
                        confidence: "certain",
                        remediation: "Move API keys to request headers (X-API-Key or Authorization).",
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
                                detail: "Session cookie on " + host + " is missing: " + missingAttrs.join(", ") + ".\nSet-Cookie: " + setCookie.substring(0, 100),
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

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Analyze Authentication Controls", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Analyzing Authentication Controls on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Send request and analyze response
    callbacks.printOutput("[Auth Analyzer] Sending request to analyze response...");
    var resp = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!resp || !resp.status) {
        callbacks.printOutput("[Auth Analyzer] Result: Could not reach target.");
        return null;
    }

    callbacks.printOutput("[Auth Analyzer] Response: HTTP " + resp.status + " (" + (resp.body ? resp.body.length : 0) + " bytes)");
    var findings = 0;

    // Check Set-Cookie attributes
    if (resp.headers) {
        var setCookie = getHeader(resp.headers, "Set-Cookie");
        if (setCookie) {
            callbacks.printOutput("[Auth Analyzer] Set-Cookie: " + setCookie.substring(0, 120));
            var cookieLower = setCookie.toLowerCase();
            var missing = [];
            if (cookieLower.indexOf("httponly") === -1) missing.push("HttpOnly");
            if (cookieLower.indexOf("secure") === -1) missing.push("Secure");
            if (cookieLower.indexOf("samesite") === -1) missing.push("SameSite");

            if (missing.length > 0) {
                callbacks.printOutput("[Auth Analyzer] FINDING: Cookie missing attributes: " + missing.join(", "));
                helpers.reportFinding(
                    "Insecure Session Cookie: Missing " + missing.join(", "),
                    "medium",
                    "The Set-Cookie header from " + targetURL + " is missing: " + missing.join(", ") +
                    ". Cookie: " + setCookie.substring(0, 200),
                    targetURL
                );
                findings++;
            } else {
                callbacks.printOutput("[Auth Analyzer] Cookie attributes look good (HttpOnly, Secure, SameSite all present).");
            }
        } else {
            callbacks.printOutput("[Auth Analyzer] No Set-Cookie header in response.");
        }

        // Check security headers
        var secHeaders = [
            { name: "X-Frame-Options", desc: "clickjacking protection" },
            { name: "X-Content-Type-Options", desc: "MIME sniffing protection" },
            { name: "Content-Security-Policy", desc: "CSP" },
            { name: "Strict-Transport-Security", desc: "HSTS" }
        ];

        callbacks.printOutput("[Auth Analyzer] Checking security headers:");
        for (var sh = 0; sh < secHeaders.length; sh++) {
            var hVal = getHeader(resp.headers, secHeaders[sh].name);
            if (hVal) {
                callbacks.printOutput("  " + secHeaders[sh].name + ": " + hVal.substring(0, 80));
            } else {
                callbacks.printOutput("  " + secHeaders[sh].name + ": MISSING (" + secHeaders[sh].desc + ")");
            }
        }
    }

    // Check for login/auth forms in response
    if (resp.body) {
        var bodyLower = resp.body.toLowerCase();
        if (bodyLower.indexOf("type=\"password\"") !== -1) {
            callbacks.printOutput("[Auth Analyzer] Login form detected in response.");
            var hasCsrf = bodyLower.indexOf("csrf") !== -1 || bodyLower.indexOf("_token") !== -1 || bodyLower.indexOf("authenticity_token") !== -1;
            if (!hasCsrf) {
                callbacks.printOutput("[Auth Analyzer] FINDING: Login form has no CSRF token.");
                helpers.reportFinding(
                    "Login Form Without CSRF Protection",
                    "medium",
                    "The login form at " + targetURL + " does not contain a CSRF token. " +
                    "This makes the login form vulnerable to CSRF-based login attacks.",
                    targetURL
                );
                findings++;
            }
        }
    }

    // Test: Send request without auth and compare
    var noAuthHeaders = {};
    var hKeys = Object.keys(headers);
    for (var hk = 0; hk < hKeys.length; hk++) {
        var lowerHk = hKeys[hk].toLowerCase();
        if (lowerHk !== "authorization" && lowerHk !== "cookie") {
            noAuthHeaders[hKeys[hk]] = headers[hKeys[hk]];
        }
    }

    callbacks.printOutput("[Auth Analyzer] Testing without auth headers...");
    var noAuthResp = helpers.makeHttpRequest(method, targetURL, noAuthHeaders, body);
    if (noAuthResp && noAuthResp.status) {
        callbacks.printOutput("[Auth Analyzer] No-auth response: HTTP " + noAuthResp.status);
        if (noAuthResp.status === resp.status && resp.status >= 200 && resp.status < 400) {
            var lenDiff = Math.abs((resp.body ? resp.body.length : 0) - (noAuthResp.body ? noAuthResp.body.length : 0));
            if (lenDiff < 100) {
                callbacks.printOutput("[Auth Analyzer] FINDING: Same response with and without auth — endpoint may not require authentication.");
                helpers.reportFinding(
                    "Missing Authentication Check",
                    "high",
                    "The endpoint " + method + " " + targetURL + " returned the same response (HTTP " +
                    resp.status + ") with and without authentication headers. The endpoint may not enforce authentication.",
                    targetURL
                );
                findings++;
            }
        }
    }

    callbacks.printOutput("[Auth Analyzer] Result: " + findings + " finding(s).");
    callbacks.printOutput("[Auth Analyzer] === Authentication analysis complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Check Session Security", "test-session");
callbacks.registerContextMenuHandler("test-session", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Checking Session Security on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var findings = 0;

    // Send two requests to check for session rotation
    callbacks.printOutput("[Auth Analyzer] Sending first request...");
    var resp1 = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp1 || !resp1.status) {
        callbacks.printOutput("[Auth Analyzer] Result: Could not reach target.");
        return null;
    }

    var cookie1 = resp1.headers ? getHeader(resp1.headers, "Set-Cookie") : null;
    callbacks.printOutput("[Auth Analyzer] Response 1: HTTP " + resp1.status);
    if (cookie1) {
        callbacks.printOutput("[Auth Analyzer] Set-Cookie 1: " + cookie1.substring(0, 100));
    }

    callbacks.printOutput("[Auth Analyzer] Sending second request...");
    var resp2 = helpers.makeHttpRequest("GET", targetURL, headers, "");
    var cookie2 = (resp2 && resp2.headers) ? getHeader(resp2.headers, "Set-Cookie") : null;
    if (cookie2) {
        callbacks.printOutput("[Auth Analyzer] Set-Cookie 2: " + cookie2.substring(0, 100));
    }

    // Check if session tokens change between requests
    if (cookie1 && cookie2) {
        var name1 = cookie1.split("=")[0];
        var val1 = cookie1.split(";")[0];
        var val2 = cookie2.split(";")[0];

        if (val1 === val2) {
            callbacks.printOutput("[Auth Analyzer] Session token unchanged between requests — no per-request rotation.");
        } else {
            callbacks.printOutput("[Auth Analyzer] Session token changed between requests — rotation in effect.");
        }
    }

    // Analyze cookie attributes in detail
    if (cookie1) {
        var parts = cookie1.toLowerCase().split(";");
        var attrs = {};
        for (var p = 0; p < parts.length; p++) {
            var trimmed = parts[p].replace(/^\s+/, "").replace(/\s+$/, "");
            attrs[trimmed.split("=")[0]] = true;
        }

        callbacks.printOutput("[Auth Analyzer] Cookie attribute analysis:");
        var attrChecks = [
            { name: "httponly", label: "HttpOnly", impact: "XSS can steal cookies" },
            { name: "secure", label: "Secure", impact: "Cookie sent over HTTP" },
            { name: "samesite", label: "SameSite", impact: "CSRF via cross-site requests" }
        ];

        for (var a = 0; a < attrChecks.length; a++) {
            var present = attrs[attrChecks[a].name] !== undefined;
            callbacks.printOutput("  " + attrChecks[a].label + ": " + (present ? "YES" : "MISSING — " + attrChecks[a].impact));
            if (!present) {
                helpers.reportFinding(
                    "Session Cookie Missing " + attrChecks[a].label,
                    "medium",
                    "The session cookie from " + targetURL + " is missing the " + attrChecks[a].label +
                    " attribute. Impact: " + attrChecks[a].impact + ". Cookie: " + cookie1.substring(0, 150),
                    targetURL
                );
                findings++;
            }
        }
    }

    callbacks.printOutput("[Auth Analyzer] Result: " + findings + " session security finding(s).");
    callbacks.printOutput("[Auth Analyzer] === Session security check complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Detect CSRF Token Usage", "test-csrf");
callbacks.registerContextMenuHandler("test-csrf", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Detecting CSRF Token Usage on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    callbacks.printOutput("[Auth Analyzer] Fetching page to analyze forms...");
    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp || !resp.body) {
        callbacks.printOutput("[Auth Analyzer] Result: No response body to analyze.");
        return null;
    }

    var body = resp.body;
    var bodyLower = body.toLowerCase();
    var findings = 0;

    // Find all forms
    var formPattern = /<form[^>]*>/gi;
    var formMatch;
    var formCount = 0;
    var formsWithCsrf = 0;
    var formsWithoutCsrf = 0;

    var csrfPatterns = ["csrf", "_token", "authenticity_token", "__requestverificationtoken", "xsrf", "anti-forgery"];

    while ((formMatch = formPattern.exec(bodyLower)) !== null) {
        formCount++;
        var formStart = formMatch.index;
        var formEnd = bodyLower.indexOf("</form>", formStart);
        if (formEnd === -1) formEnd = bodyLower.length;
        var formContent = bodyLower.substring(formStart, formEnd);

        var isPost = formContent.indexOf("method=\"post\"") !== -1 || formContent.indexOf("method='post'") !== -1;
        var hasCsrf = false;

        for (var c = 0; c < csrfPatterns.length; c++) {
            if (formContent.indexOf(csrfPatterns[c]) !== -1) {
                hasCsrf = true;
                break;
            }
        }

        // Extract action for reporting
        var actionMatch = /action=["']([^"']+)["']/.exec(body.substring(formStart, formStart + 500));
        var action = actionMatch ? actionMatch[1] : "(default)";

        if (isPost && !hasCsrf) {
            formsWithoutCsrf++;
            callbacks.printOutput("[Auth Analyzer] FINDING: POST form without CSRF token (action: " + action + ")");
            helpers.reportFinding(
                "POST Form Without CSRF Token",
                "medium",
                "A POST form at " + targetURL + " (action: " + action + ") does not contain a CSRF token. " +
                "This form may be vulnerable to Cross-Site Request Forgery.",
                targetURL
            );
            findings++;
        } else if (hasCsrf) {
            formsWithCsrf++;
            callbacks.printOutput("[Auth Analyzer] Form has CSRF token (action: " + action + ")");
        }
    }

    // Check meta tags for CSRF tokens (common in SPA frameworks)
    var metaCsrf = bodyLower.indexOf("name=\"csrf") !== -1 || bodyLower.indexOf("name=\"_csrf") !== -1;
    if (metaCsrf) {
        callbacks.printOutput("[Auth Analyzer] CSRF token found in meta tag (SPA-style protection).");
    }

    callbacks.printOutput("[Auth Analyzer] Summary: " + formCount + " forms found, " + formsWithCsrf + " with CSRF, " + formsWithoutCsrf + " without CSRF");
    callbacks.printOutput("[Auth Analyzer] Result: " + findings + " CSRF finding(s).");
    callbacks.printOutput("[Auth Analyzer] === CSRF detection complete ===\n");
    return null;
});

callbacks.printOutput("[Auth Analyzer] Extension loaded — analyzing authentication mechanisms and session security");
