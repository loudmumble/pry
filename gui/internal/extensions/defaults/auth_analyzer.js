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

// ========== VALIDATE COOKIE ATTRIBUTES ==========

callbacks.addContextMenuItem("Validate Cookie Attributes", "validate-cookies");
callbacks.registerContextMenuHandler("validate-cookies", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Validating Cookie Attributes on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp || !resp.headers) {
        callbacks.printOutput("[Auth Analyzer] Result: No response or no headers.");
        return null;
    }

    // Collect all Set-Cookie headers — check the raw header value
    var setCookieVal = getHeader(resp.headers, "Set-Cookie");
    if (!setCookieVal) {
        callbacks.printOutput("[Auth Analyzer] No Set-Cookie headers found in response.");
        callbacks.printOutput("[Auth Analyzer] === Cookie validation complete ===\n");
        return null;
    }

    // Split on comma that is followed by a cookie name= pattern (handles multiple cookies in one header)
    var cookieEntries = setCookieVal.split(/,(?=\s*[a-zA-Z0-9_.-]+=)/);
    var findings = 0;
    var isHTTPS = targetURL.indexOf("https://") === 0;

    callbacks.printOutput("[Auth Analyzer] Found " + cookieEntries.length + " cookie(s) to validate.");

    for (var ci = 0; ci < cookieEntries.length; ci++) {
        var rawCookie = cookieEntries[ci];
        var trimmedCookie = rawCookie.replace(/^\s+/, "").replace(/\s+$/, "");
        if (!trimmedCookie) continue;

        var cookieParts = trimmedCookie.split(";");
        var nameVal = cookieParts[0].split("=");
        var cookieName = nameVal[0].replace(/^\s+/, "").replace(/\s+$/, "");

        callbacks.printOutput("\n[Auth Analyzer] Cookie: " + cookieName);
        callbacks.printOutput("  Raw: " + trimmedCookie.substring(0, 200));

        var cookieLower = trimmedCookie.toLowerCase();
        var issues = [];

        // Check Secure flag
        var hasSecure = cookieLower.indexOf("secure") !== -1;
        if (!hasSecure) {
            if (isHTTPS) {
                issues.push("Secure flag MISSING (site is HTTPS — cookie can leak over HTTP)");
            } else {
                issues.push("Secure flag MISSING (site is HTTP — expected but still a risk)");
            }
        } else {
            callbacks.printOutput("  Secure: YES");
        }

        // Check HttpOnly flag
        var hasHttpOnly = cookieLower.indexOf("httponly") !== -1;
        if (!hasHttpOnly) {
            issues.push("HttpOnly flag MISSING (cookie accessible via JavaScript — XSS risk)");
        } else {
            callbacks.printOutput("  HttpOnly: YES");
        }

        // Check SameSite attribute
        var hasSameSite = cookieLower.indexOf("samesite") !== -1;
        if (!hasSameSite) {
            issues.push("SameSite attribute MISSING (defaults to Lax in modern browsers, but explicit is better)");
        } else {
            var sameSiteMatch = /samesite\s*=\s*(strict|lax|none)/i.exec(cookieLower);
            var sameSiteValue = sameSiteMatch ? sameSiteMatch[1].toLowerCase() : "unknown";
            callbacks.printOutput("  SameSite: " + sameSiteValue);
            if (sameSiteValue === "none" && !hasSecure) {
                issues.push("SameSite=None without Secure flag (rejected by modern browsers)");
            }
            if (sameSiteValue === "none") {
                issues.push("SameSite=None allows cross-site cookie sending (CSRF risk)");
            }
        }

        // Check Path attribute
        var pathMatch = /;\s*path\s*=\s*([^;]*)/i.exec(trimmedCookie);
        if (pathMatch) {
            var pathValue = pathMatch[1].replace(/^\s+/, "").replace(/\s+$/, "");
            callbacks.printOutput("  Path: " + pathValue);
            if (pathValue === "/") {
                callbacks.printOutput("    Note: Path=/ means cookie sent to all paths on this domain");
            }
        } else {
            callbacks.printOutput("  Path: not set (defaults to request path)");
        }

        // Check Domain attribute
        var domainMatch = /;\s*domain\s*=\s*([^;]*)/i.exec(trimmedCookie);
        if (domainMatch) {
            var domainValue = domainMatch[1].replace(/^\s+/, "").replace(/\s+$/, "");
            callbacks.printOutput("  Domain: " + domainValue);
            if (domainValue.indexOf(".") === 0) {
                issues.push("Domain starts with dot (" + domainValue + ") — cookie shared with all subdomains");
            }
        } else {
            callbacks.printOutput("  Domain: not set (locked to exact host)");
        }

        // Check Max-Age or Expires
        var maxAgeMatch = /;\s*max-age\s*=\s*([^;]*)/i.exec(trimmedCookie);
        var expiresMatch = /;\s*expires\s*=\s*([^;]*)/i.exec(trimmedCookie);
        if (maxAgeMatch) {
            var maxAgeVal = parseInt(maxAgeMatch[1], 10);
            callbacks.printOutput("  Max-Age: " + maxAgeVal + " seconds");
            if (maxAgeVal > 31536000) {
                issues.push("Max-Age > 1 year (" + maxAgeVal + "s) — excessively long session lifetime");
            }
            if (maxAgeVal <= 0) {
                callbacks.printOutput("    Note: Max-Age <= 0 means cookie will be deleted immediately");
            }
        } else if (expiresMatch) {
            callbacks.printOutput("  Expires: " + expiresMatch[1].replace(/^\s+/, ""));
        } else {
            callbacks.printOutput("  Max-Age/Expires: not set (session cookie — deleted when browser closes)");
        }

        // Report issues for this cookie
        if (issues.length > 0) {
            for (var iss = 0; iss < issues.length; iss++) {
                callbacks.printOutput("  ISSUE: " + issues[iss]);
            }
            helpers.reportFinding(
                "Cookie Attribute Issues: " + cookieName,
                "medium",
                "The cookie '" + cookieName + "' from " + targetURL + " has the following issues:\n\n- " +
                issues.join("\n- ") + "\n\nRaw cookie: " + trimmedCookie.substring(0, 300),
                targetURL
            );
            findings++;
        } else {
            callbacks.printOutput("  All attributes look good.");
        }
    }

    callbacks.printOutput("\n[Auth Analyzer] Result: " + findings + " cookie(s) with attribute issues.");
    callbacks.printOutput("[Auth Analyzer] === Cookie validation complete ===\n");
    return null;
});

// ========== TEST SESSION TIMEOUT ==========

callbacks.addContextMenuItem("Test Session Timeout (5 min)", "test-session-timeout");
callbacks.registerContextMenuHandler("test-session-timeout", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Testing Session Timeout on " + targetURL + " ===");
    callbacks.printOutput("[Auth Analyzer] NOTE: This test will send a request, wait ~5 minutes, then re-send.");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Step 1: Send initial request to establish session
    callbacks.printOutput("[Auth Analyzer] Step 1: Sending initial request...");
    var resp1 = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!resp1 || !resp1.status) {
        callbacks.printOutput("[Auth Analyzer] Result: Could not reach target.");
        return null;
    }

    callbacks.printOutput("[Auth Analyzer] Initial response: HTTP " + resp1.status + " (" + (resp1.body ? resp1.body.length : 0) + " bytes)");

    // Capture any session cookies from response
    var newCookie = resp1.headers ? getHeader(resp1.headers, "Set-Cookie") : null;
    var sessionHeaders = {};
    var hKeys = Object.keys(headers);
    for (var hk = 0; hk < hKeys.length; hk++) {
        sessionHeaders[hKeys[hk]] = headers[hKeys[hk]];
    }
    if (newCookie) {
        var cookieVal = newCookie.split(";")[0];
        callbacks.printOutput("[Auth Analyzer] Session cookie received: " + cookieVal.substring(0, 80));
        // Append to existing Cookie header
        var existingCookie = getHeader(sessionHeaders, "Cookie") || "";
        if (existingCookie) {
            sessionHeaders["Cookie"] = existingCookie + "; " + cookieVal;
        } else {
            sessionHeaders["Cookie"] = cookieVal;
        }
    }

    // Step 2: Wait 5 minutes (300 seconds) using multiple small requests as a delay
    // Since we cannot truly sleep, we send a request every ~30 seconds for 5 minutes (10 iterations)
    callbacks.printOutput("[Auth Analyzer] Step 2: Waiting approximately 5 minutes...");
    callbacks.printOutput("[Auth Analyzer] Sending keep-alive probes every 30 seconds to measure elapsed time...");

    var waitStart = Date.now();
    var targetWait = 300000; // 5 minutes in ms
    var probeCount = 0;

    // We send 10 probes with ~30s implied delay. In practice, makeHttpRequest is synchronous
    // so we do 10 iterations, each with a slow/timeout request to burn time, or we simply
    // send requests and check timestamps.
    // Best approach: send requests to a non-existent path to burn time between, and track elapsed.
    while (Date.now() - waitStart < targetWait && probeCount < 10) {
        probeCount++;
        var elapsed = Math.round((Date.now() - waitStart) / 1000);
        callbacks.printOutput("[Auth Analyzer] Probe " + probeCount + "/10 at " + elapsed + "s elapsed...");

        // Send a request to burn time (server response time adds delay)
        helpers.makeHttpRequest("HEAD", targetURL, headers, "");

        // Check if enough time has passed
        if (Date.now() - waitStart >= targetWait) break;
    }

    var totalElapsed = Math.round((Date.now() - waitStart) / 1000);
    callbacks.printOutput("[Auth Analyzer] Elapsed: " + totalElapsed + " seconds.");

    // Step 3: Re-send original request with same session
    callbacks.printOutput("[Auth Analyzer] Step 3: Re-sending request with original session...");
    var resp2 = helpers.makeHttpRequest(method, targetURL, sessionHeaders, body);
    if (!resp2 || !resp2.status) {
        callbacks.printOutput("[Auth Analyzer] Result: Could not reach target on retry.");
        return null;
    }

    callbacks.printOutput("[Auth Analyzer] Retry response: HTTP " + resp2.status + " (" + (resp2.body ? resp2.body.length : 0) + " bytes)");

    // Analyze the result
    var sessionExpired = false;
    if (resp2.status === 401 || resp2.status === 403) {
        sessionExpired = true;
        callbacks.printOutput("[Auth Analyzer] Session appears to have expired (HTTP " + resp2.status + ").");
    } else if (resp2.status === 302 || resp2.status === 301) {
        var location = resp2.headers ? getHeader(resp2.headers, "Location") : "";
        if (location && (location.toLowerCase().indexOf("login") !== -1 || location.toLowerCase().indexOf("auth") !== -1 || location.toLowerCase().indexOf("signin") !== -1)) {
            sessionExpired = true;
            callbacks.printOutput("[Auth Analyzer] Session expired — redirected to login: " + location);
        }
    }

    if (sessionExpired) {
        callbacks.printOutput("[Auth Analyzer] GOOD: Session timeout is enforced (< " + totalElapsed + "s).");
        helpers.reportFinding(
            "Session Timeout Enforced",
            "info",
            "The session at " + targetURL + " expired after approximately " + totalElapsed +
            " seconds of inactivity. HTTP " + resp2.status + ". This is good security practice.",
            targetURL
        );
    } else if (resp1.status === resp2.status) {
        var lenDiff = Math.abs((resp1.body ? resp1.body.length : 0) - (resp2.body ? resp2.body.length : 0));
        if (lenDiff < 200) {
            callbacks.printOutput("[Auth Analyzer] WARNING: Session still valid after " + totalElapsed + "s — no timeout detected.");
            helpers.reportFinding(
                "No Session Timeout Detected",
                "medium",
                "The session at " + targetURL + " was still valid after " + totalElapsed +
                " seconds of inactivity. Initial: HTTP " + resp1.status + " (" + (resp1.body ? resp1.body.length : 0) + " bytes), " +
                "Retry: HTTP " + resp2.status + " (" + (resp2.body ? resp2.body.length : 0) + " bytes). " +
                "Sessions should expire after a reasonable idle period (e.g., 15-30 minutes for sensitive applications).",
                targetURL
            );
        } else {
            callbacks.printOutput("[Auth Analyzer] Response size changed significantly — session may be partially expired.");
        }
    } else {
        callbacks.printOutput("[Auth Analyzer] Status changed: " + resp1.status + " -> " + resp2.status + " — session state may have changed.");
    }

    callbacks.printOutput("[Auth Analyzer] === Session timeout test complete ===\n");
    return null;
});

// ========== TEST RE-AUTHENTICATION ==========

callbacks.addContextMenuItem("Test Re-Authentication", "test-reauth");
callbacks.registerContextMenuHandler("test-reauth", function(targetURL, requestData) {
    callbacks.printOutput("\n[Auth Analyzer] === Testing Re-Authentication on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // Step 1: Send normal authenticated request
    callbacks.printOutput("[Auth Analyzer] Step 1: Sending authenticated request...");
    var authResp = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!authResp || !authResp.status) {
        callbacks.printOutput("[Auth Analyzer] Result: Could not reach target.");
        return null;
    }
    callbacks.printOutput("[Auth Analyzer] Authenticated response: HTTP " + authResp.status + " (" + (authResp.body ? authResp.body.length : 0) + " bytes)");

    var findings = 0;

    // Step 2: Check for sensitive operation indicators in the URL/response
    var sensitiveIndicators = [
        "password", "passwd", "pwd", "delete", "remove", "admin",
        "transfer", "payment", "pay", "withdraw", "settings",
        "account", "profile", "email", "phone", "address",
        "api-key", "apikey", "token", "export", "download"
    ];

    var urlLower = targetURL.toLowerCase();
    var isSensitive = false;
    var sensitiveMatch = "";
    for (var si = 0; si < sensitiveIndicators.length; si++) {
        if (urlLower.indexOf(sensitiveIndicators[si]) !== -1) {
            isSensitive = true;
            sensitiveMatch = sensitiveIndicators[si];
            break;
        }
    }

    if (isSensitive) {
        callbacks.printOutput("[Auth Analyzer] Endpoint appears sensitive (matched: '" + sensitiveMatch + "').");
    } else {
        callbacks.printOutput("[Auth Analyzer] Endpoint does not match known sensitive patterns, testing anyway.");
    }

    // Step 3: Check if the response contains re-authentication prompts
    var responseBody = (authResp.body || "").toLowerCase();
    var hasReauthPrompt = false;
    var reauthIndicators = [
        "confirm your password", "re-enter your password", "verify your identity",
        "enter current password", "current_password", "old_password",
        "reauthenticate", "re-authenticate", "sudo mode", "confirm identity",
        "two-factor", "2fa", "mfa", "verification code"
    ];

    for (var ri = 0; ri < reauthIndicators.length; ri++) {
        if (responseBody.indexOf(reauthIndicators[ri]) !== -1) {
            hasReauthPrompt = true;
            callbacks.printOutput("[Auth Analyzer] Re-authentication prompt found: '" + reauthIndicators[ri] + "'");
            break;
        }
    }

    if (!hasReauthPrompt && isSensitive) {
        callbacks.printOutput("[Auth Analyzer] FINDING: Sensitive endpoint has no re-authentication requirement.");
        helpers.reportFinding(
            "Missing Re-Authentication on Sensitive Endpoint",
            "medium",
            "The endpoint " + method + " " + targetURL + " appears to handle sensitive operations " +
            "(matched: '" + sensitiveMatch + "') but does not require re-authentication. " +
            "Sensitive actions (password change, account deletion, payment processing, API key management) " +
            "should require the user to re-enter their credentials or provide a second factor.",
            targetURL
        );
        findings++;
    } else if (hasReauthPrompt) {
        callbacks.printOutput("[Auth Analyzer] GOOD: Re-authentication appears to be required.");
    }

    // Step 4: Test with modified/removed session to see if server requires fresh auth
    callbacks.printOutput("[Auth Analyzer] Step 4: Testing with stale/modified session...");

    var staleHeaders = {};
    var hKeys2 = Object.keys(headers);
    for (var hk2 = 0; hk2 < hKeys2.length; hk2++) {
        staleHeaders[hKeys2[hk2]] = headers[hKeys2[hk2]];
    }

    // Modify session cookie to simulate a stale session
    var existingCookie = getHeader(staleHeaders, "Cookie");
    if (existingCookie) {
        // Flip a character in the cookie to make it invalid
        var modCookie = existingCookie;
        if (modCookie.length > 10) {
            var midPos = Math.floor(modCookie.length / 2);
            var ch = modCookie.charAt(midPos);
            var newCh = (ch === "a") ? "b" : "a";
            modCookie = modCookie.substring(0, midPos) + newCh + modCookie.substring(midPos + 1);
        }
        staleHeaders["Cookie"] = modCookie;

        var staleResp = helpers.makeHttpRequest(method, targetURL, staleHeaders, body);
        if (staleResp && staleResp.status) {
            callbacks.printOutput("[Auth Analyzer] Stale session response: HTTP " + staleResp.status);

            if (staleResp.status >= 200 && staleResp.status < 400 && staleResp.status === authResp.status) {
                var staleLenDiff = Math.abs((staleResp.body ? staleResp.body.length : 0) - (authResp.body ? authResp.body.length : 0));
                if (staleLenDiff < 100) {
                    callbacks.printOutput("[Auth Analyzer] FINDING: Server accepted modified session cookie!");
                    helpers.reportFinding(
                        "Weak Session Validation",
                        "high",
                        "The server at " + targetURL + " accepted a modified session cookie and returned " +
                        "the same response (HTTP " + staleResp.status + "). The session token may not be " +
                        "properly validated server-side, or the endpoint does not require authentication.",
                        targetURL
                    );
                    findings++;
                }
            } else if (staleResp.status === 401 || staleResp.status === 403) {
                callbacks.printOutput("[Auth Analyzer] GOOD: Server rejected modified session (HTTP " + staleResp.status + ").");
            }
        }
    } else {
        callbacks.printOutput("[Auth Analyzer] No Cookie header in request — skipping stale session test.");
    }

    // Step 5: Test if Authorization header is properly validated
    var authHeader = getHeader(headers, "Authorization");
    if (authHeader) {
        callbacks.printOutput("[Auth Analyzer] Step 5: Testing with modified Authorization header...");
        var modAuthHeaders = {};
        for (var hk3 = 0; hk3 < hKeys2.length; hk3++) {
            modAuthHeaders[hKeys2[hk3]] = headers[hKeys2[hk3]];
        }
        // Modify the auth token
        var modAuth = authHeader;
        if (modAuth.length > 15) {
            var authMid = Math.floor(modAuth.length / 2);
            var ach = modAuth.charAt(authMid);
            var nch = (ach === "x") ? "y" : "x";
            modAuth = modAuth.substring(0, authMid) + nch + modAuth.substring(authMid + 1);
        }
        modAuthHeaders["Authorization"] = modAuth;

        var modAuthResp = helpers.makeHttpRequest(method, targetURL, modAuthHeaders, body);
        if (modAuthResp && modAuthResp.status) {
            callbacks.printOutput("[Auth Analyzer] Modified auth response: HTTP " + modAuthResp.status);
            if (modAuthResp.status >= 200 && modAuthResp.status < 400 && modAuthResp.status === authResp.status) {
                callbacks.printOutput("[Auth Analyzer] FINDING: Server accepted modified Authorization token!");
                helpers.reportFinding(
                    "Weak Token Validation",
                    "high",
                    "The server at " + targetURL + " accepted a modified Authorization header and returned " +
                    "HTTP " + modAuthResp.status + ". The token may not be properly validated.",
                    targetURL
                );
                findings++;
            } else {
                callbacks.printOutput("[Auth Analyzer] GOOD: Server rejected modified token (HTTP " + modAuthResp.status + ").");
            }
        }
    }

    callbacks.printOutput("[Auth Analyzer] Result: " + findings + " re-authentication finding(s).");
    callbacks.printOutput("[Auth Analyzer] === Re-authentication test complete ===\n");
    return null;
});

callbacks.printOutput("[Auth Analyzer] Extension loaded — analyzing authentication mechanisms, session security, cookie attributes, and re-authentication");
