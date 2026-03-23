// SAML Raider — SAML assertion detection and analysis
// Detects SAMLResponse/SAMLRequest parameters, decodes them, and checks for weaknesses.

registerExtenderCallbacks({
    extensionName: "SAML Raider",
    extensionDescription: "Detects SAML assertions in requests and responses, decodes them, and checks for signature validation weaknesses",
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

function extractParam(data, paramName) {
    if (!data) return null;
    var parts = data.split("&");
    for (var i = 0; i < parts.length; i++) {
        var eqIdx = parts[i].indexOf("=");
        if (eqIdx !== -1) {
            var key = parts[i].substring(0, eqIdx);
            if (key === paramName) {
                var value = parts[i].substring(eqIdx + 1);
                try {
                    return helpers.urlDecode(value);
                } catch (e) {
                    return value;
                }
            }
        }
    }
    return null;
}

function tryBase64Decode(str) {
    if (!str) return null;
    try {
        return helpers.base64Decode(str);
    } catch (e) {
        return null;
    }
}

function analyzeSAML(decoded, paramName, url) {
    var issues = [];

    if (!decoded || decoded.length < 10) return issues;

    var isSAML = decoded.indexOf("saml") !== -1 ||
        decoded.indexOf("SAML") !== -1 ||
        decoded.indexOf("Assertion") !== -1 ||
        decoded.indexOf("urn:oasis:names:tc:SAML") !== -1;

    if (!isSAML) return issues;

    // Check for signature presence
    var hasSignature = decoded.indexOf("SignatureValue") !== -1 ||
        decoded.indexOf("ds:Signature") !== -1 ||
        decoded.indexOf("DigestValue") !== -1;

    var hasSignedInfo = decoded.indexOf("SignedInfo") !== -1;

    if (!hasSignature) {
        issues.push({
            name: "SAML Assertion Without Signature",
            detail: "SAML " + paramName + " at " + url + " does not contain a digital signature. " +
                "Unsigned SAML assertions can be forged by attackers to impersonate any user.",
            severity: "high",
            confidence: "firm",
            remediation: "Ensure all SAML assertions are digitally signed and that the service provider validates signatures.",
            url: url
        });
    }

    // Check for XML signature wrapping indicators
    var assertionCount = 0;
    var searchStr = decoded;
    var idx = searchStr.indexOf("<saml:Assertion");
    while (idx !== -1) {
        assertionCount++;
        searchStr = searchStr.substring(idx + 16);
        idx = searchStr.indexOf("<saml:Assertion");
    }
    // Also check without namespace prefix
    searchStr = decoded;
    idx = searchStr.indexOf("<Assertion");
    while (idx !== -1) {
        assertionCount++;
        searchStr = searchStr.substring(idx + 10);
        idx = searchStr.indexOf("<Assertion");
    }

    if (assertionCount > 1) {
        issues.push({
            name: "Potential SAML XML Signature Wrapping",
            detail: "Multiple SAML Assertion elements (" + assertionCount + ") detected in " + paramName + " at " + url + ". " +
                "This may indicate an XML Signature Wrapping (XSW) attack where a forged assertion is injected alongside the signed one.",
            severity: "medium",
            confidence: "tentative",
            remediation: "Implement strict XML schema validation and ensure only one Assertion element is processed.",
            url: url
        });
    }

    // Check for weak signature algorithms
    var weakSigAlgs = [
        { pattern: "rsa-sha1", name: "RSA-SHA1" },
        { pattern: "dsa-sha1", name: "DSA-SHA1" },
        { pattern: "sha1", name: "SHA1" }
    ];
    for (var s = 0; s < weakSigAlgs.length; s++) {
        if (decoded.toLowerCase().indexOf(weakSigAlgs[s].pattern) !== -1) {
            issues.push({
                name: "SAML Weak Signature Algorithm: " + weakSigAlgs[s].name,
                detail: "SAML assertion uses weak signature algorithm " + weakSigAlgs[s].name + " in " + paramName + " at " + url + ". " +
                    "SHA-1 based algorithms are considered cryptographically weak.",
                severity: "medium",
                confidence: "firm",
                remediation: "Use SHA-256 or stronger signature algorithms for SAML assertions.",
                url: url
            });
            break;
        }
    }

    // Check for NotBefore/NotOnOrAfter conditions
    var hasConditions = decoded.indexOf("Conditions") !== -1;
    var hasNotBefore = decoded.indexOf("NotBefore") !== -1;
    var hasNotOnOrAfter = decoded.indexOf("NotOnOrAfter") !== -1;

    if (hasConditions && (!hasNotBefore || !hasNotOnOrAfter)) {
        issues.push({
            name: "SAML Assertion Missing Time Constraints",
            detail: "SAML assertion in " + paramName + " at " + url + " has Conditions element but is missing " +
                (!hasNotBefore ? "NotBefore" : "") + (!hasNotOnOrAfter ? " NotOnOrAfter" : "") +
                " attribute(s). This may allow replay attacks.",
            severity: "medium",
            confidence: "tentative",
            remediation: "Include both NotBefore and NotOnOrAfter in SAML Conditions to prevent replay attacks.",
            url: url
        });
    }

    // Extract and report SAML metadata as info
    var issuerMatch = /<(?:saml:)?Issuer[^>]*>([^<]+)<\//.exec(decoded);
    var nameIDMatch = /<(?:saml:)?NameID[^>]*>([^<]+)<\//.exec(decoded);
    var destMatch = /Destination="([^"]+)"/.exec(decoded);

    if (issues.length === 0 || issuerMatch || nameIDMatch) {
        var detail = "SAML " + paramName + " detected at " + url + ".";
        if (issuerMatch) detail += " Issuer: " + issuerMatch[1] + ".";
        if (nameIDMatch) detail += " NameID: " + nameIDMatch[1] + ".";
        if (destMatch) detail += " Destination: " + destMatch[1] + ".";
        if (hasSignature) detail += " Signature present.";

        issues.push({
            name: "SAML Assertion Detected",
            detail: detail,
            severity: "info",
            confidence: "certain",
            remediation: "Review SAML implementation for adherence to SAML 2.0 security best practices.",
            url: url
        });
    }

    return issues;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];

        var url = req.url;
        var issues = [];

        // Check URL query string
        var qIdx = url.indexOf("?");
        var queryStr = qIdx !== -1 ? url.substring(qIdx + 1) : "";

        // Check request body
        var body = req.body || "";

        // Search both query string and body for SAML parameters
        var sources = [queryStr, body];
        var samlParams = ["SAMLResponse", "SAMLRequest"];

        for (var s = 0; s < sources.length; s++) {
            for (var p = 0; p < samlParams.length; p++) {
                var value = extractParam(sources[s], samlParams[p]);
                if (value) {
                    var decoded = tryBase64Decode(value);
                    if (decoded) {
                        var samlIssues = analyzeSAML(decoded, samlParams[p], url);
                        for (var si = 0; si < samlIssues.length; si++) {
                            issues.push(samlIssues[si]);
                        }
                    }
                }
            }
        }

        // Check response body for SAML content
        if (resp && resp.body) {
            var respBody = resp.body;
            if (respBody.indexOf("SAMLResponse") !== -1 || respBody.indexOf("SAMLRequest") !== -1) {
                // Look for base64-encoded SAML in response
                var samlValuePattern = /(?:SAMLResponse|SAMLRequest)[^a-zA-Z0-9]*(?:value="|>)([a-zA-Z0-9+\/=]+)/g;
                samlValuePattern.lastIndex = 0;
                var match;
                while ((match = samlValuePattern.exec(respBody)) !== null) {
                    var decoded2 = tryBase64Decode(match[1]);
                    if (decoded2) {
                        var respIssues = analyzeSAML(decoded2, "SAMLResponse (in response body)", url);
                        for (var ri = 0; ri < respIssues.length; ri++) {
                            issues.push(respIssues[ri]);
                        }
                    }
                }
            }
        }

        if (issues.length > 0) {
            callbacks.printOutput("[SAML Raider] Found " + issues.length + " SAML finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("Analyze SAML Assertions", "scan");
callbacks.addContextMenuItem("Test SAML Signature Bypass", "test-signature");
callbacks.addContextMenuItem("Test XXE in SAML", "test-xxe");
callbacks.printOutput("[SAML Raider] Extension loaded — monitoring for SAML assertions and security weaknesses");
