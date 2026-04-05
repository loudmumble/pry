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

callbacks.printOutput("[OAuth Scanner] Extension loaded — monitoring for OAuth authorization flows");
