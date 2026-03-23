// JWT Editor — JWT token detection and security analysis
// Detects JWT tokens in responses, decodes them, and checks for security weaknesses.

registerExtenderCallbacks({
    extensionName: "JWT Editor",
    extensionDescription: "Detects and analyzes JWT tokens in HTTP responses for security weaknesses including alg:none and weak algorithms",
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

function base64urlDecode(str) {
    var padded = str.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4 !== 0) {
        padded += "=";
    }
    try {
        return helpers.base64Decode(padded);
    } catch (e) {
        return null;
    }
}

function safeJsonParse(str) {
    if (!str) return null;
    try {
        return JSON.parse(str);
    } catch (e) {
        return null;
    }
}

var weakAlgorithms = ["HS256", "HS384", "HS512"];
var noneAlgorithms = ["none", "None", "NONE", "nOnE"];

function analyzeJWT(token, url, source) {
    var issues = [];
    var parts = token.split(".");
    if (parts.length < 2) return issues;

    var headerStr = base64urlDecode(parts[0]);
    var payloadStr = base64urlDecode(parts[1]);
    var header = safeJsonParse(headerStr);
    var payload = safeJsonParse(payloadStr);

    if (!header) return issues;

    var alg = header.alg || "unknown";
    var typ = header.typ || "unknown";

    // Check for alg:none vulnerability
    var isNone = false;
    for (var i = 0; i < noneAlgorithms.length; i++) {
        if (alg === noneAlgorithms[i]) {
            isNone = true;
            break;
        }
    }

    if (isNone) {
        issues.push({
            name: "JWT Algorithm None Vulnerability",
            detail: "JWT token found in " + source + " uses algorithm 'none', allowing token forgery without a secret key. " +
                "Header: " + headerStr + " | Source: " + url,
            severity: "high",
            confidence: "certain",
            remediation: "Reject JWTs with alg:none on the server side. Whitelist only specific allowed algorithms (e.g., RS256, ES256).",
            url: url
        });
        return issues;
    }

    // Check for weak symmetric algorithms
    var isWeakAlg = false;
    for (var w = 0; w < weakAlgorithms.length; w++) {
        if (alg === weakAlgorithms[w]) {
            isWeakAlg = true;
            break;
        }
    }

    if (isWeakAlg) {
        issues.push({
            name: "JWT Uses Weak Symmetric Algorithm: " + alg,
            detail: "JWT token in " + source + " uses symmetric algorithm '" + alg + "' which may be vulnerable to brute-force " +
                "attacks if a weak secret key is used. Consider asymmetric algorithms (RS256, ES256). Source: " + url,
            severity: "medium",
            confidence: "tentative",
            remediation: "Use asymmetric algorithms (RS256, ES256) instead of symmetric HMAC algorithms, or ensure a strong secret key (256+ bits).",
            url: url
        });
    }

    // Check token expiration
    if (payload) {
        var now = Math.floor(Date.now() / 1000);

        if (!payload.exp) {
            issues.push({
                name: "JWT Token Without Expiration",
                detail: "JWT token in " + source + " does not contain an 'exp' (expiration) claim. " +
                    "Tokens without expiration never expire and can be replayed indefinitely. Algorithm: " + alg + " | Source: " + url,
                severity: "medium",
                confidence: "certain",
                remediation: "Always include an 'exp' claim in JWT tokens with a reasonable expiration time.",
                url: url
            });
        } else if (payload.exp < now) {
            issues.push({
                name: "JWT Token Expired",
                detail: "JWT token in " + source + " has expired (exp: " + payload.exp + ", now: " + now + "). " +
                    "If the server still accepts this token, it indicates improper expiration validation. Algorithm: " + alg + " | Source: " + url,
                severity: "info",
                confidence: "certain",
                remediation: "Verify that the server properly rejects expired tokens.",
                url: url
            });
        }

        // Check for missing issuer
        if (!payload.iss) {
            issues.push({
                name: "JWT Token Missing Issuer",
                detail: "JWT token in " + source + " lacks an 'iss' (issuer) claim, which can make token validation less strict. " +
                    "Algorithm: " + alg + " | Source: " + url,
                severity: "info",
                confidence: "certain",
                remediation: "Include an 'iss' claim and validate it server-side to prevent token misuse across services.",
                url: url
            });
        }
    }

    // Info-level detection for normal JWT
    if (issues.length === 0) {
        issues.push({
            name: "JWT Token Detected",
            detail: "JWT token found in " + source + ". Algorithm: " + alg + ", Type: " + typ +
                (payload && payload.iss ? ", Issuer: " + payload.iss : "") +
                (payload && payload.exp ? ", Expires: " + payload.exp : "") +
                " | Source: " + url,
            severity: "info",
            confidence: "certain",
            remediation: "Ensure JWT tokens are transmitted securely and validated properly on the server side.",
            url: url
        });
    }

    return issues;
}

var jwtPattern = /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]*/g;

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!resp || !req || !req.url) return [];

        var url = req.url;
        var issues = [];

        // Check Authorization header
        var authHeader = getHeader(resp.headers, "Authorization");
        if (!authHeader) {
            authHeader = getHeader(req.headers, "Authorization");
        }
        if (authHeader) {
            var bearerMatch = /[Bb]earer\s+(eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]*)/.exec(authHeader);
            if (bearerMatch) {
                var authIssues = analyzeJWT(bearerMatch[1], url, "Authorization header");
                for (var a = 0; a < authIssues.length; a++) {
                    issues.push(authIssues[a]);
                }
            }
        }

        // Check Set-Cookie headers for JWTs
        var setCookie = getHeader(resp.headers, "Set-Cookie");
        if (setCookie) {
            jwtPattern.lastIndex = 0;
            var cookieMatch;
            while ((cookieMatch = jwtPattern.exec(setCookie)) !== null) {
                var cookieIssues = analyzeJWT(cookieMatch[0], url, "Set-Cookie header");
                for (var c = 0; c < cookieIssues.length; c++) {
                    issues.push(cookieIssues[c]);
                }
            }
        }

        // Check response body for JWTs
        if (resp.body && resp.body.length > 10) {
            jwtPattern.lastIndex = 0;
            var bodyMatch;
            var bodyCount = 0;
            while ((bodyMatch = jwtPattern.exec(resp.body)) !== null && bodyCount < 10) {
                var bodyIssues = analyzeJWT(bodyMatch[0], url, "response body");
                for (var b = 0; b < bodyIssues.length; b++) {
                    issues.push(bodyIssues[b]);
                }
                bodyCount++;
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[JWT Editor] Found " + issues.length + " JWT finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Scan for JWT Issues", "scan");
callbacks.addContextMenuItem("Decode JWT Token", "decode");
callbacks.addContextMenuItem("Test alg:none Attack", "test-alg-none");
callbacks.printOutput("[JWT Editor] Extension loaded — scanning for JWT tokens and security weaknesses");
