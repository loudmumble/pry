// OAuth Scanner — OAuth flow detection and security analysis
// Detects OAuth authorization flows, checks for missing state parameters and open redirect risks.

registerExtenderCallbacks({
    extensionName: "OAuth Scanner",
    extensionDescription: "Detects OAuth authorization flows and checks for security misconfigurations including missing state and open redirect",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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
    // Check for common open redirect patterns
    if (redirectUri.indexOf("@") !== -1) return true;
    if (redirectUri.indexOf("\\") !== -1) return true;
    if (/^https?:\/\/[^\/]*\.\./.test(redirectUri)) return true;
    if (/^https?:\/\/[^\/]*%/.test(redirectUri)) return true;
    // Check for different domain in redirect_uri
    if (/^https?:\/\//.test(redirectUri)) {
        var match = /^https?:\/\/([^\/\?#]+)/.exec(redirectUri);
        if (match) {
            var host = match[1].toLowerCase();
            if (host.indexOf("localhost") === -1 && host.indexOf("127.0.0.1") === -1) {
                // External redirect_uri might be suspicious
                return false; // Can't determine without original host context
            }
        }
    }
    return false;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];
        var params = getQueryParams(url);

        // Check body params for POST requests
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

        // Merge params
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

        // Check for missing state parameter on authorization requests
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

        // Check for open redirect in redirect_uri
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

        // Check response_type parameter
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

        // Token endpoint detection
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

        // Check for authorization code in URL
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

        // General OAuth flow info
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

callbacks.addContextMenuItem("Scan OAuth Flow", "scan");
callbacks.addContextMenuItem("Test Open Redirect in OAuth", "test-redirect");
callbacks.addContextMenuItem("Check State Parameter", "test-state");
callbacks.printOutput("[OAuth Scanner] Extension loaded — monitoring for OAuth authorization flows");
