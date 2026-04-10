// OAuth Scanner — OAuth flow detection and active security testing
// Detects OAuth authorization flows, checks for missing state parameters and open redirect risks.
// Active testing: CSRF state check, redirect_uri manipulation, misconfiguration detection.

registerExtenderCallbacks({
    extensionName: "OAuth Scanner",
    extensionDescription: "Detects OAuth authorization flows and actively tests for CSRF, redirect_uri manipulation, and misconfigurations",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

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

function getQueryParams(url) {
    var params = {};
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return params;
    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) {
        queryStr = queryStr.substring(0, hashIdx);
    }
    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx !== -1) {
            var key = pairs[i].substring(0, eqIdx).toLowerCase();
            var value = pairs[i].substring(eqIdx + 1);
            try {
                params[key] = helpers.urlDecode(value);
            } catch (e) {
                params[key] = value;
            }
        }
    }
    return params;
}

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#:]+)/i.exec(url);
    return match ? match[1] : "";
}

var authEndpointPatterns = [
    /\/oauth\/authorize/i,
    /\/oauth2\/authorize/i,
    /\/oauth\/auth/i,
    /\/authorize\?/i,
    /\/auth\/realms\//i,
    /\/connect\/authorize/i,
    /\/as\/authorization/i
];

var tokenEndpointPatterns = [
    /\/oauth\/token/i,
    /\/oauth2\/token/i,
    /\/token\b/i,
    /\/connect\/token/i,
    /\/as\/token/i
];

function isAuthEndpoint(url) {
    for (var i = 0; i < authEndpointPatterns.length; i++) {
        if (authEndpointPatterns[i].test(url)) return true;
    }
    return false;
}

function isTokenEndpoint(url) {
    for (var i = 0; i < tokenEndpointPatterns.length; i++) {
        if (tokenEndpointPatterns[i].test(url)) return true;
    }
    return false;
}

function isOpenRedirect(redirectUri) {
    if (!redirectUri) return false;
    if (redirectUri.indexOf("@") !== -1) return true;
    if (redirectUri.indexOf("\\") !== -1) return true;
    if (/^https?:\/\/[^\/]*\.\./.test(redirectUri)) return true;
    if (/^https?:\/\/[^\/]*%/.test(redirectUri)) return true;
    return false;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];
        var params = getQueryParams(url);

        var bodyParams = {};
        if (req.body && req.method === "POST") {
            var bodyPairs = req.body.split("&");
            for (var bp = 0; bp < bodyPairs.length; bp++) {
                var eqIdx = bodyPairs[bp].indexOf("=");
                if (eqIdx !== -1) {
                    bodyParams[bodyPairs[bp].substring(0, eqIdx).toLowerCase()] = bodyPairs[bp].substring(eqIdx + 1);
                }
            }
        }

        var allParams = {};
        var pKeys = Object.keys(params);
        for (var pk = 0; pk < pKeys.length; pk++) {
            allParams[pKeys[pk]] = params[pKeys[pk]];
        }
        var bKeys = Object.keys(bodyParams);
        for (var bk = 0; bk < bKeys.length; bk++) {
            allParams[bKeys[bk]] = bodyParams[bKeys[bk]];
        }

        var hasResponseType = allParams["response_type"] !== undefined;
        var hasGrantType = allParams["grant_type"] !== undefined;
        var hasClientId = allParams["client_id"] !== undefined;
        var hasRedirectUri = allParams["redirect_uri"] !== undefined;
        var hasState = allParams["state"] !== undefined;
        var hasCode = allParams["code"] !== undefined;
        var redirectUri = allParams["redirect_uri"] || "";

        var isAuth = isAuthEndpoint(url);
        var isToken = isTokenEndpoint(url);
        var isOAuthFlow = isAuth || isToken || hasResponseType || hasGrantType || (hasClientId && hasRedirectUri);

        if (!isOAuthFlow) return [];

        if ((isAuth || hasResponseType) && !hasState) {
            issues.push({
                name: "OAuth Missing State Parameter",
                detail: "OAuth authorization request at " + url + " does not include a 'state' parameter. " +
                    "This makes the flow vulnerable to CSRF attacks where an attacker can forge authorization requests.",
                severity: "medium",
                confidence: "certain",
                remediation: "Always include a cryptographically random 'state' parameter in OAuth authorization requests and validate it on callback.",
                url: url
            });
        }

        if (hasRedirectUri && isOpenRedirect(redirectUri)) {
            issues.push({
                name: "OAuth Open Redirect in redirect_uri",
                detail: "The redirect_uri parameter contains potentially malicious patterns that could lead to open redirect: " +
                    redirectUri + " at " + url,
                severity: "high",
                confidence: "firm",
                remediation: "Implement strict redirect_uri validation. Use exact match comparison against pre-registered URIs.",
                url: url
            });
        }

        if (hasResponseType) {
            var responseType = allParams["response_type"];
            if (responseType === "token") {
                issues.push({
                    name: "OAuth Implicit Flow Detected",
                    detail: "OAuth implicit flow (response_type=token) detected at " + url + ". " +
                        "The implicit flow exposes access tokens in URL fragments, making them vulnerable to interception.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Use Authorization Code flow with PKCE instead of the implicit flow.",
                    url: url
                });
            }
        }

        if (isToken) {
            issues.push({
                name: "OAuth Token Endpoint Detected",
                detail: "OAuth token endpoint identified at " + url + ". Grant type: " +
                    (allParams["grant_type"] || "unknown") + ".",
                severity: "info",
                confidence: "certain",
                remediation: "Ensure token endpoint uses TLS, validates client credentials, and implements rate limiting.",
                url: url
            });
        }

        if (hasCode) {
            issues.push({
                name: "OAuth Authorization Code in URL",
                detail: "OAuth authorization code detected in request at " + url + ". " +
                    "Ensure codes are single-use and expire quickly.",
                severity: "info",
                confidence: "certain",
                remediation: "Implement single-use authorization codes with short expiration (< 10 minutes).",
                url: url
            });
        }

        if (isAuth && issues.length === 0) {
            issues.push({
                name: "OAuth Authorization Flow Detected",
                detail: "OAuth authorization endpoint identified at " + url +
                    ". Response type: " + (allParams["response_type"] || "unknown") +
                    ", Client ID: " + (allParams["client_id"] || "unknown") + ".",
                severity: "info",
                confidence: "certain",
                remediation: "Review OAuth implementation against current best practices (RFC 6749, OAuth 2.1).",
                url: url
            });
        }

        if (issues.length > 0) {
            callbacks.printOutput("[OAuth Scanner] Found " + issues.length + " OAuth finding(s) at " + url);
        }
        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Test OAuth CSRF", "test-csrf");
callbacks.registerContextMenuHandler("test-csrf", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing OAuth CSRF (State Parameter) on " + targetURL + " ===");

    var params = getQueryParams(targetURL);
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    // Check if this looks like an OAuth endpoint
    var hasClientId = params["client_id"] !== undefined;
    var hasResponseType = params["response_type"] !== undefined;
    var hasRedirectUri = params["redirect_uri"] !== undefined;
    var hasState = params["state"] !== undefined;

    if (!hasClientId && !hasResponseType && !isAuthEndpoint(targetURL)) {
        callbacks.printOutput("[OAuth Scanner] Result: URL does not appear to be an OAuth authorization endpoint.");
        return null;
    }

    // Test 1: Check if state parameter exists
    if (!hasState) {
        callbacks.printOutput("[OAuth Scanner] FINDING: No 'state' parameter found — vulnerable to CSRF.");
        helpers.reportFinding(
            "OAuth CSRF: Missing State Parameter",
            "medium",
            "The OAuth authorization request at " + targetURL + " does not include a 'state' parameter. " +
            "An attacker can forge authorization requests, potentially linking the victim's account to an attacker-controlled OAuth account.",
            targetURL
        );
    } else {
        var stateValue = params["state"];
        callbacks.printOutput("[OAuth Scanner] State parameter found: " + stateValue.substring(0, 40) + (stateValue.length > 40 ? "..." : ""));

        // Test 2: Check state entropy — low-entropy states can be guessed
        var isNumericOnly = /^[0-9]+$/.test(stateValue);
        var isShort = stateValue.length < 8;
        var isSequential = /^(1|0|123|abc|test|state)/i.test(stateValue);

        if (isNumericOnly && isShort) {
            callbacks.printOutput("[OAuth Scanner] FINDING: State parameter appears low-entropy (short numeric): " + stateValue);
            helpers.reportFinding(
                "OAuth Weak State Parameter",
                "medium",
                "The state parameter '" + stateValue + "' at " + targetURL + " is a short numeric value, " +
                "making it guessable. Use at least 32 bytes of cryptographically random data.",
                targetURL
            );
        } else if (isSequential) {
            callbacks.printOutput("[OAuth Scanner] FINDING: State parameter appears predictable: " + stateValue);
            helpers.reportFinding(
                "OAuth Predictable State Parameter",
                "medium",
                "The state parameter '" + stateValue + "' at " + targetURL + " appears predictable. " +
                "Use cryptographically random values for CSRF protection.",
                targetURL
            );
        } else {
            callbacks.printOutput("[OAuth Scanner] State parameter appears sufficiently random (" + stateValue.length + " chars).");
        }
    }

    // Test 3: Send request without state and see if server accepts it
    var urlNoState = targetURL.replace(/[&?]state=[^&]*/g, "");
    if (urlNoState !== targetURL) {
        callbacks.printOutput("[OAuth Scanner] Sending request without state parameter...");
        var resp = helpers.makeHttpRequest(method, urlNoState, headers, "");
        if (resp && resp.status) {
            callbacks.printOutput("[OAuth Scanner] Response without state: HTTP " + resp.status);
            if (resp.status >= 200 && resp.status < 400) {
                callbacks.printOutput("[OAuth Scanner] FINDING: Server accepted OAuth request without state parameter.");
                helpers.reportFinding(
                    "OAuth Server Accepts Requests Without State",
                    "medium",
                    "The OAuth authorization endpoint at " + targetURL + " accepted a request with the state " +
                    "parameter removed (HTTP " + resp.status + "). The server should reject requests missing the state parameter.",
                    targetURL
                );
            } else {
                callbacks.printOutput("[OAuth Scanner] Result: Server rejected request without state (HTTP " + resp.status + "). Good.");
            }
        }
    }

    callbacks.printOutput("[OAuth Scanner] === CSRF test complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Test Redirect URI Manipulation", "test-redirect");
callbacks.registerContextMenuHandler("test-redirect", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing Redirect URI Manipulation on " + targetURL + " ===");

    var params = getQueryParams(targetURL);
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var originalRedirectUri = params["redirect_uri"];

    if (!originalRedirectUri) {
        callbacks.printOutput("[OAuth Scanner] Result: No redirect_uri parameter found in URL. Cannot test manipulation.");
        return null;
    }

    callbacks.printOutput("[OAuth Scanner] Original redirect_uri: " + originalRedirectUri);

    var baseUrl = getBaseUrl(targetURL);
    var redirectBase = getBaseUrl(originalRedirectUri);

    // Generate manipulation payloads
    var manipulations = [
        { name: "Attacker domain", value: "https://evil.com/callback" },
        { name: "Subdomain injection", value: redirectBase + ".evil.com/callback" },
        { name: "Path traversal", value: originalRedirectUri + "/../../../evil" },
        { name: "URL encoding bypass", value: originalRedirectUri + "%2f..%2f..%2fevil" },
        { name: "Fragment injection", value: originalRedirectUri + "#@evil.com" },
        { name: "Open redirect chain", value: originalRedirectUri + "?next=https://evil.com" },
        { name: "Backslash variant", value: originalRedirectUri.replace(/\//g, "\\") },
        { name: "Null byte", value: originalRedirectUri + "%00.evil.com" }
    ];

    var findings = 0;
    for (var i = 0; i < manipulations.length; i++) {
        var manip = manipulations[i];
        var testUrl = targetURL.replace(
            "redirect_uri=" + helpers.urlEncode(originalRedirectUri),
            "redirect_uri=" + helpers.urlEncode(manip.value)
        );
        // If the simple replace didn't work, try with raw value
        if (testUrl === targetURL) {
            testUrl = targetURL.replace(
                "redirect_uri=" + originalRedirectUri,
                "redirect_uri=" + helpers.urlEncode(manip.value)
            );
        }

        callbacks.printOutput("[OAuth Scanner] Testing: " + manip.name + " -> " + manip.value.substring(0, 60));
        var resp = helpers.makeHttpRequest(method, testUrl, headers, "");

        if (resp && resp.status) {
            var accepted = resp.status >= 200 && resp.status < 400;
            // Check if response contains a redirect to our manipulated URI
            var locationHeader = (resp.headers) ? getHeader(resp.headers, "Location") : null;
            var redirectsToPayload = locationHeader && locationHeader.indexOf("evil") !== -1;

            if (accepted && redirectsToPayload) {
                callbacks.printOutput("[OAuth Scanner] FINDING: Server redirected to manipulated URI! (" + manip.name + ") HTTP " + resp.status);
                helpers.reportFinding(
                    "OAuth Redirect URI Manipulation: " + manip.name,
                    "high",
                    "The OAuth endpoint at " + targetURL + " accepted a manipulated redirect_uri (" +
                    manip.name + ": " + manip.value + ") and redirected to it (HTTP " + resp.status +
                    ", Location: " + locationHeader + "). An attacker can steal authorization codes.",
                    targetURL
                );
                findings++;
            } else if (accepted) {
                callbacks.printOutput("[OAuth Scanner] HTTP " + resp.status + " (accepted but no redirect to payload detected)");
            } else {
                callbacks.printOutput("[OAuth Scanner] HTTP " + resp.status + " (rejected)");
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[OAuth Scanner] Result: No redirect_uri manipulation bypasses detected.");
    } else {
        callbacks.printOutput("[OAuth Scanner] Result: " + findings + " redirect_uri manipulation(s) succeeded.");
    }
    callbacks.printOutput("[OAuth Scanner] === Redirect URI test complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Detect OAuth Misconfig", "test-misconfig");
callbacks.registerContextMenuHandler("test-misconfig", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Detecting OAuth Misconfigurations on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var baseUrl = getBaseUrl(targetURL);
    var findings = 0;

    // Test 1: Check well-known OpenID configuration
    var wellKnownPaths = [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/oauth/.well-known/openid-configuration"
    ];

    for (var w = 0; w < wellKnownPaths.length; w++) {
        var configUrl = baseUrl + wellKnownPaths[w];
        callbacks.printOutput("[OAuth Scanner] Checking: " + configUrl);
        var configResp = helpers.makeHttpRequest("GET", configUrl, headers, "");
        if (configResp && configResp.status === 200 && configResp.body) {
            callbacks.printOutput("[OAuth Scanner] Result: OpenID configuration found at " + configUrl);
            try {
                var config = JSON.parse(configResp.body);
                if (config.token_endpoint) {
                    callbacks.printOutput("[OAuth Scanner]   Token endpoint: " + config.token_endpoint);
                }
                if (config.authorization_endpoint) {
                    callbacks.printOutput("[OAuth Scanner]   Authorization endpoint: " + config.authorization_endpoint);
                }
                if (config.registration_endpoint) {
                    callbacks.printOutput("[OAuth Scanner] FINDING: Dynamic client registration endpoint exposed: " + config.registration_endpoint);
                    helpers.reportFinding(
                        "OAuth Dynamic Client Registration Exposed",
                        "medium",
                        "The OAuth server at " + baseUrl + " exposes a dynamic client registration endpoint at " +
                        config.registration_endpoint + ". An attacker can register a malicious OAuth client and use it for phishing or token theft.",
                        targetURL
                    );
                    findings++;
                }
                if (config.grant_types_supported) {
                    callbacks.printOutput("[OAuth Scanner]   Grant types: " + config.grant_types_supported.join(", "));
                    var grantTypes = config.grant_types_supported;
                    for (var g = 0; g < grantTypes.length; g++) {
                        if (grantTypes[g] === "implicit") {
                            callbacks.printOutput("[OAuth Scanner] FINDING: Implicit flow is supported.");
                            findings++;
                        }
                        if (grantTypes[g] === "password" || grantTypes[g] === "client_credentials") {
                            callbacks.printOutput("[OAuth Scanner] WARNING: " + grantTypes[g] + " grant type supported.");
                        }
                    }
                }
            } catch (e) {
                callbacks.printOutput("[OAuth Scanner] Could not parse configuration JSON.");
            }
            break;
        }
    }

    // Test 2: Check token endpoint for open registration (try POST with client_credentials)
    var tokenPaths = ["/oauth/token", "/oauth2/token", "/token", "/connect/token"];
    for (var t = 0; t < tokenPaths.length; t++) {
        var tokenUrl = baseUrl + tokenPaths[t];
        callbacks.printOutput("[OAuth Scanner] Probing token endpoint: " + tokenUrl);
        var tokenResp = helpers.makeHttpRequest("POST", tokenUrl, {
            "Content-Type": "application/x-www-form-urlencoded"
        }, "grant_type=client_credentials");

        if (tokenResp && tokenResp.status) {
            callbacks.printOutput("[OAuth Scanner] Token endpoint " + tokenUrl + " responded: HTTP " + tokenResp.status);
            if (tokenResp.status === 200 && tokenResp.body && tokenResp.body.indexOf("access_token") !== -1) {
                callbacks.printOutput("[OAuth Scanner] FINDING: Token endpoint issued token without client credentials!");
                helpers.reportFinding(
                    "OAuth Token Endpoint Accepts Unauthenticated Requests",
                    "high",
                    "The token endpoint at " + tokenUrl + " issued an access token for a client_credentials grant " +
                    "without proper client authentication. This allows unauthorized token generation.",
                    targetURL
                );
                findings++;
            }
        }
    }

    // Test 3: Check if token endpoint responds to GET (should be POST-only)
    for (var tg = 0; tg < tokenPaths.length; tg++) {
        var tokenGetUrl = baseUrl + tokenPaths[tg] + "?grant_type=authorization_code&code=test&redirect_uri=https://evil.com";
        var getResp = helpers.makeHttpRequest("GET", tokenGetUrl, headers, "");
        if (getResp && getResp.status === 200) {
            callbacks.printOutput("[OAuth Scanner] FINDING: Token endpoint accepts GET requests at " + baseUrl + tokenPaths[tg]);
            helpers.reportFinding(
                "OAuth Token Endpoint Accepts GET Requests",
                "medium",
                "The token endpoint at " + baseUrl + tokenPaths[tg] + " responds to GET requests. " +
                "Token endpoints should only accept POST to prevent token leakage via referrer headers and server logs.",
                targetURL
            );
            findings++;
            break;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[OAuth Scanner] Result: No obvious misconfigurations detected.");
    } else {
        callbacks.printOutput("[OAuth Scanner] Result: " + findings + " misconfiguration(s) found.");
    }
    callbacks.printOutput("[OAuth Scanner] === Misconfiguration test complete ===\n");
    return null;
});

// ========== NEW: Test PKCE Downgrade ==========

callbacks.addContextMenuItem("Test PKCE Downgrade", "test-pkce-downgrade");
callbacks.registerContextMenuHandler("test-pkce-downgrade", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing PKCE Downgrade on " + targetURL + " ===");

    var params = getQueryParams(targetURL);
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    // Build auth request without code_challenge
    var urlWithoutPKCE = targetURL
        .replace(/[&?]code_challenge=[^&]*/g, "")
        .replace(/[&?]code_challenge_method=[^&]*/g, "");

    // Ensure response_type=code is present for auth code flow
    if (urlWithoutPKCE.indexOf("response_type") === -1) {
        urlWithoutPKCE += (urlWithoutPKCE.indexOf("?") !== -1 ? "&" : "?") + "response_type=code";
    }

    callbacks.printOutput("[OAuth Scanner] Sending auth request WITHOUT code_challenge...");
    callbacks.printOutput("[OAuth Scanner] URL: " + urlWithoutPKCE.substring(0, 120) + (urlWithoutPKCE.length > 120 ? "..." : ""));

    var resp = helpers.makeHttpRequest(method, urlWithoutPKCE, headers, "");

    if (!resp) {
        callbacks.printOutput("[OAuth Scanner] No response from server.");
        return null;
    }

    callbacks.printOutput("[OAuth Scanner] Response: HTTP " + resp.status);

    var locationHeader = resp.headers ? getHeader(resp.headers, "Location") : null;
    var accepted = resp.status >= 200 && resp.status < 400;
    var hasError = false;

    if (resp.body) {
        hasError = resp.body.indexOf("code_challenge") !== -1 || resp.body.indexOf("pkce") !== -1 || resp.body.indexOf("PKCE") !== -1;
    }
    if (locationHeader) {
        hasError = hasError || locationHeader.indexOf("error") !== -1;
    }

    if (accepted && !hasError) {
        callbacks.printOutput("[OAuth Scanner] FINDING: Server accepted auth request without PKCE code_challenge!");
        helpers.reportFinding(
            "OAuth PKCE Downgrade Possible",
            "high",
            "The OAuth authorization endpoint at " + targetURL + " accepted an authorization request without " +
            "code_challenge and code_challenge_method parameters (HTTP " + resp.status + "). " +
            "An attacker can intercept the authorization code and exchange it at the token endpoint " +
            "without needing the code_verifier, defeating PKCE protection.",
            targetURL
        );
    } else if (hasError) {
        callbacks.printOutput("[OAuth Scanner] GOOD: Server requires PKCE — rejected request without code_challenge.");
        helpers.reportFinding(
            "OAuth PKCE Enforcement Active",
            "info",
            "The OAuth endpoint at " + targetURL + " rejected the authorization request when code_challenge was removed. PKCE is properly enforced.",
            targetURL
        );
    } else {
        callbacks.printOutput("[OAuth Scanner] HTTP " + resp.status + " — unclear if PKCE is enforced. Manual review recommended.");
    }

    callbacks.printOutput("[OAuth Scanner] === PKCE downgrade test complete ===\n");
    return null;
});

// ========== NEW: Test Scope Escalation ==========

callbacks.addContextMenuItem("Test Scope Escalation", "test-scope-escalation");
callbacks.registerContextMenuHandler("test-scope-escalation", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing Scope Escalation on " + targetURL + " ===");

    var params = getQueryParams(targetURL);
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var originalScope = params["scope"] || "";

    callbacks.printOutput("[OAuth Scanner] Original scope: " + (originalScope || "(none)"));

    // Broad / privileged scopes to try adding
    var escalatedScopes = [
        "admin", "write", "read:all", "user:admin", "openid profile email",
        "offline_access", "read write delete", "api:full", "scope:all",
        "manage", "super_admin", "root", "accounts:read", "accounts:write"
    ];

    var findings = 0;
    for (var i = 0; i < escalatedScopes.length; i++) {
        var testScope = originalScope ? originalScope + " " + escalatedScopes[i] : escalatedScopes[i];
        var testUrl = targetURL;

        // Replace or add scope param
        if (params["scope"] !== undefined) {
            testUrl = targetURL.replace(
                /scope=[^&]*/,
                "scope=" + helpers.urlEncode(testScope)
            );
        } else {
            testUrl = targetURL + (targetURL.indexOf("?") !== -1 ? "&" : "?") + "scope=" + helpers.urlEncode(testScope);
        }

        var resp = helpers.makeHttpRequest(method, testUrl, headers, "");
        if (!resp) continue;

        var locationHeader = resp.headers ? getHeader(resp.headers, "Location") : null;
        var accepted = resp.status >= 200 && resp.status < 400;
        var hasInvalidScope = false;

        if (resp.body) {
            hasInvalidScope = resp.body.indexOf("invalid_scope") !== -1 || resp.body.indexOf("Invalid scope") !== -1;
        }
        if (locationHeader) {
            hasInvalidScope = hasInvalidScope || locationHeader.indexOf("invalid_scope") !== -1;
        }

        if (accepted && !hasInvalidScope) {
            callbacks.printOutput("[OAuth Scanner] FINDING: Escalated scope accepted: " + testScope);
            helpers.reportFinding(
                "OAuth Scope Escalation: " + escalatedScopes[i],
                "high",
                "The OAuth authorization endpoint at " + targetURL + " accepted an escalated scope request. " +
                "Original scope: '" + originalScope + "'. Escalated scope: '" + testScope + "' (HTTP " + resp.status + "). " +
                "The server does not properly validate requested scopes against client-authorized scopes.",
                targetURL
            );
            findings++;
        } else {
            callbacks.printOutput("[OAuth Scanner] Scope '" + escalatedScopes[i] + "' " + (hasInvalidScope ? "rejected (invalid_scope)" : "HTTP " + resp.status));
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[OAuth Scanner] No scope escalation possible — server validates scopes correctly.");
    } else {
        callbacks.printOutput("[OAuth Scanner] RESULT: " + findings + " scope escalation(s) accepted.");
    }

    callbacks.printOutput("[OAuth Scanner] === Scope escalation test complete ===\n");
    return null;
});

// ========== NEW: Test Token Endpoint CORS ==========

callbacks.addContextMenuItem("Test Token Endpoint CORS", "test-token-cors");
callbacks.registerContextMenuHandler("test-token-cors", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing Token Endpoint CORS on " + targetURL + " ===");

    var baseUrl = getBaseUrl(targetURL);
    var tokenPaths = ["/oauth/token", "/oauth2/token", "/token", "/connect/token", "/as/token"];
    var findings = 0;

    // Also try the URL itself if it looks like a token endpoint
    if (isTokenEndpoint(targetURL)) {
        tokenPaths = [targetURL.replace(baseUrl, "")];
    }

    var testOrigins = [
        "https://evil.com",
        "https://attacker.com",
        "null"
    ];

    for (var tp = 0; tp < tokenPaths.length; tp++) {
        var tokenUrl = baseUrl + tokenPaths[tp];

        for (var oi = 0; oi < testOrigins.length; oi++) {
            var testOrigin = testOrigins[oi];
            callbacks.printOutput("[OAuth Scanner] Sending OPTIONS to " + tokenUrl + " with Origin: " + testOrigin);

            var preflightHeaders = {
                "Origin": testOrigin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, Authorization"
            };

            var resp = helpers.makeHttpRequest("OPTIONS", tokenUrl, preflightHeaders, "");
            if (!resp || !resp.headers) continue;

            var acao = getHeader(resp.headers, "Access-Control-Allow-Origin");
            var acac = getHeader(resp.headers, "Access-Control-Allow-Credentials");

            if (!acao) {
                callbacks.printOutput("[OAuth Scanner]   No ACAO header (Origin: " + testOrigin + ")");
                continue;
            }

            var reflected = acao === testOrigin || acao.toLowerCase() === testOrigin.toLowerCase();
            var isWildcard = acao === "*";
            var credEnabled = acac && acac.toLowerCase() === "true";

            if (reflected || isWildcard) {
                var severity = credEnabled ? "high" : "medium";
                callbacks.printOutput("[OAuth Scanner] FINDING: Token endpoint CORS allows " + testOrigin + " (ACAO: " + acao + ", Credentials: " + (credEnabled ? "true" : "false") + ")");
                helpers.reportFinding(
                    "OAuth Token Endpoint CORS Misconfiguration",
                    severity,
                    "The OAuth token endpoint at " + tokenUrl + " responds to preflight requests with " +
                    "Access-Control-Allow-Origin: " + acao +
                    (credEnabled ? " and Access-Control-Allow-Credentials: true" : "") +
                    " for Origin: " + testOrigin + ". " +
                    "A malicious website can make cross-origin requests to the token endpoint" +
                    (credEnabled ? " with credentials, enabling token theft." : "."),
                    targetURL
                );
                findings++;
            } else {
                callbacks.printOutput("[OAuth Scanner]   ACAO: " + acao + " (Origin: " + testOrigin + " not reflected)");
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[OAuth Scanner] No CORS issues found on token endpoints.");
    } else {
        callbacks.printOutput("[OAuth Scanner] RESULT: " + findings + " token endpoint CORS issue(s) found.");
    }

    callbacks.printOutput("[OAuth Scanner] === Token endpoint CORS test complete ===\n");
    return null;
});

// ========== NEW: Test redirect_uri Advanced Manipulation ==========

callbacks.addContextMenuItem("Test redirect_uri Advanced", "test-redirect-advanced");
callbacks.registerContextMenuHandler("test-redirect-advanced", function(targetURL, requestData) {
    callbacks.printOutput("\n[OAuth Scanner] === Testing Advanced redirect_uri Manipulation on " + targetURL + " ===");

    var params = getQueryParams(targetURL);
    var method = (requestData && requestData.method) ? requestData.method : "GET";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var originalRedirectUri = params["redirect_uri"];

    if (!originalRedirectUri) {
        callbacks.printOutput("[OAuth Scanner] No redirect_uri parameter found. Cannot test.");
        return null;
    }

    var redirectHost = getHost(originalRedirectUri);
    var redirectBase = getBaseUrl(originalRedirectUri);

    callbacks.printOutput("[OAuth Scanner] Original redirect_uri: " + originalRedirectUri);
    callbacks.printOutput("[OAuth Scanner] Redirect host: " + redirectHost);

    // Advanced manipulation payloads
    var manipulations = [
        // Subdomain variants
        { name: "Subdomain: evil.target", value: "https://evil." + redirectHost + "/callback" },
        { name: "Subdomain: target.evil", value: "https://" + redirectHost + ".evil.com/callback" },
        { name: "Subdomain: any.target", value: "https://anything." + redirectHost + "/callback" },
        // Path traversal variants
        { name: "Path traversal /..", value: originalRedirectUri + "/../../evil" },
        { name: "Path traversal %2f..", value: originalRedirectUri + "%2f..%2f..%2fevil" },
        { name: "Path traversal ..;", value: originalRedirectUri + "/..;/evil" },
        // Parameter injection
        { name: "Param injection @", value: redirectBase + "/@evil.com" },
        { name: "Param injection ?redirect", value: originalRedirectUri + "?redirect=https://evil.com" },
        { name: "Param injection #", value: originalRedirectUri + "#@evil.com" },
        { name: "Param injection %23", value: originalRedirectUri + "%23@evil.com" },
        // Scheme manipulation
        { name: "HTTP downgrade", value: originalRedirectUri.replace(/^https:/, "http:") },
        { name: "Data URI", value: "data:text/html,<script>alert(1)</script>" },
        { name: "JavaScript URI", value: "javascript:alert(1)" },
        // URL confusion
        { name: "Backslash confusion", value: "https://evil.com\\" + redirectHost },
        { name: "CRLF injection", value: originalRedirectUri + "%0d%0aLocation:%20https://evil.com" },
        { name: "Unicode confusable", value: originalRedirectUri.replace(/o/g, "%u006f") },
        // Wildcard abuse
        { name: "Localhost redirect", value: "http://localhost/callback" },
        { name: "127.0.0.1 redirect", value: "http://127.0.0.1/callback" }
    ];

    var findings = 0;
    for (var i = 0; i < manipulations.length; i++) {
        var manip = manipulations[i];
        var testUrl = targetURL;

        // Replace redirect_uri
        if (params["redirect_uri"] !== undefined) {
            testUrl = targetURL.replace(
                /redirect_uri=[^&]*/,
                "redirect_uri=" + helpers.urlEncode(manip.value)
            );
        }

        var resp = helpers.makeHttpRequest(method, testUrl, headers, "");
        if (!resp) continue;

        var locationHeader = resp.headers ? getHeader(resp.headers, "Location") : null;
        var accepted = resp.status >= 200 && resp.status < 400;
        var redirectsToPayload = locationHeader && (locationHeader.indexOf("evil") !== -1 || locationHeader.indexOf("localhost") !== -1 || locationHeader.indexOf("127.0.0.1") !== -1);

        if (accepted && redirectsToPayload) {
            callbacks.printOutput("[OAuth Scanner] FINDING: " + manip.name + " => redirected! (HTTP " + resp.status + ", Location: " + (locationHeader || "").substring(0, 80) + ")");
            helpers.reportFinding(
                "OAuth redirect_uri Advanced Bypass: " + manip.name,
                "high",
                "The OAuth endpoint at " + targetURL + " accepted a manipulated redirect_uri (" +
                manip.name + ": " + manip.value + ") and redirected to it (HTTP " + resp.status +
                "). An attacker can steal authorization codes or tokens via redirect_uri manipulation.",
                targetURL
            );
            findings++;
        } else if (accepted) {
            callbacks.printOutput("[OAuth Scanner] " + manip.name + ": HTTP " + resp.status + " (accepted, no redirect to payload)");
        } else {
            callbacks.printOutput("[OAuth Scanner] " + manip.name + ": HTTP " + resp.status + " (rejected)");
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[OAuth Scanner] No advanced redirect_uri bypasses found.");
    } else {
        callbacks.printOutput("[OAuth Scanner] RESULT: " + findings + " advanced redirect_uri bypass(es) found.");
    }

    callbacks.printOutput("[OAuth Scanner] === Advanced redirect_uri test complete ===\n");
    return null;
});

callbacks.printOutput("[OAuth Scanner] Extension loaded — monitoring for OAuth authorization flows + 7 active tests");
