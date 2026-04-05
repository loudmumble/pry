// ViewState Editor — .NET ViewState detection, analysis, and active vulnerability testing
// Passive: Detects __VIEWSTATE, decodes, checks MAC validation.
// Active: Analyze ViewState contents, test for unprotected deserialization.

registerExtenderCallbacks({
    extensionName: "ViewState Editor",
    extensionDescription: "Detects and analyzes .NET ViewState: base64 decode, MAC validation check, deserialization testing",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var seenViewStates = {};

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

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

function extractHiddenField(body, fieldName) {
    var patterns = [
        new RegExp('name="' + fieldName + '"[^>]*value="([^"]*)"', 'i'),
        new RegExp("name='" + fieldName + "'[^>]*value='([^']*)'", 'i'),
        new RegExp('value="([^"]*)"[^>]*name="' + fieldName + '"', 'i')
    ];

    for (var i = 0; i < patterns.length; i++) {
        var match = patterns[i].exec(body);
        if (match && match[1]) {
            return match[1];
        }
    }
    return null;
}

function analyzeViewState(b64Value) {
    var result = {
        size: b64Value.length,
        decoded: "",
        decodedSize: 0,
        hasMac: false,
        version: "unknown",
        readable: ""
    };

    try {
        var decoded = helpers.base64Decode(b64Value);
        result.decoded = decoded;
        result.decodedSize = decoded.length;

        if (decoded.length > 2) {
            var firstByte = decoded.charCodeAt(0);
            if (firstByte === 255) {
                result.version = "v2 (ASP.NET 2.0+)";
            } else {
                result.version = "v1 (ASP.NET 1.x)";
            }
        }

        if (decoded.length > 20) {
            var tail = decoded.substring(decoded.length - 20);
            var nonPrintable = 0;
            for (var t = 0; t < tail.length; t++) {
                var code = tail.charCodeAt(t);
                if (code < 32 || code > 126) nonPrintable++;
            }
            result.hasMac = nonPrintable > 14;
        }

        var readableParts = [];
        var currentStr = "";
        for (var d = 0; d < decoded.length && d < 2000; d++) {
            var c = decoded.charCodeAt(d);
            if (c >= 32 && c <= 126) {
                currentStr = currentStr + decoded.charAt(d);
            } else {
                if (currentStr.length >= 4) {
                    readableParts.push(currentStr);
                }
                currentStr = "";
            }
        }
        if (currentStr.length >= 4) readableParts.push(currentStr);
        result.readable = readableParts.slice(0, 20).join(", ");

    } catch (e) {
        result.decoded = "(base64 decode failed)";
    }

    return result;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp || !resp.body) return [];

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var body = resp.body;
        var contentType = (getHeader(resp.headers, "Content-Type") || "").toLowerCase();

        if (contentType.indexOf("html") === -1) return [];

        var viewStateKey = host + ":" + path;
        if (seenViewStates[viewStateKey]) return [];

        var viewState = extractHiddenField(body, "__VIEWSTATE");
        if (!viewState) return [];

        seenViewStates[viewStateKey] = true;
        var issues = [];
        var viewStateGenerator = extractHiddenField(body, "__VIEWSTATEGENERATOR");
        var eventValidation = extractHiddenField(body, "__EVENTVALIDATION");

        var analysis = analyzeViewState(viewState);

        var detailParts = [];
        detailParts.push("ViewState detected at " + url);
        detailParts.push("Base64 size: " + analysis.size + " chars (" + analysis.decodedSize + " bytes decoded)");
        detailParts.push("Version: " + analysis.version);
        detailParts.push("MAC protection: " + (analysis.hasMac ? "Likely enabled" : "Possibly DISABLED"));

        if (viewStateGenerator) {
            detailParts.push("__VIEWSTATEGENERATOR: " + viewStateGenerator);
        }
        if (eventValidation) {
            detailParts.push("__EVENTVALIDATION: present (" + eventValidation.length + " chars)");
        }

        if (analysis.readable) {
            detailParts.push("Readable strings: " + analysis.readable);
        }

        var severity = "info";
        var remediation = "Review ViewState contents for sensitive data. Ensure MAC validation is enabled.";

        if (!analysis.hasMac) {
            severity = "medium";
            remediation = "ViewState MAC validation appears DISABLED. Enable it in web.config: <pages enableViewStateMac=\"true\" />";
            detailParts.push("\nWARNING: ViewState MAC validation appears disabled — potential deserialization vulnerability!");
        }

        issues.push({
            name: "ASP.NET ViewState" + (analysis.hasMac ? "" : " (MAC Disabled)") + ": " + path,
            detail: detailParts.join("\n"),
            severity: severity,
            confidence: analysis.hasMac ? "tentative" : "firm",
            remediation: remediation,
            url: url
        });

        callbacks.printOutput("[ViewState Editor] ViewState at " + path + " — MAC: " + (analysis.hasMac ? "enabled" : "DISABLED") + ", size: " + analysis.size);

        // Evict cache
        var keys = Object.keys(seenViewStates);
        if (keys.length > 500) {
            var removeCount = keys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenViewStates[keys[r]];
            }
        }

        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Analyze ViewState", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[ViewState Editor] === Analyzing ViewState at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    callbacks.printOutput("[ViewState Editor] Fetching page...");
    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp || !resp.body) {
        callbacks.printOutput("[ViewState Editor] Result: No response body.");
        return null;
    }

    var viewState = extractHiddenField(resp.body, "__VIEWSTATE");
    if (!viewState) {
        callbacks.printOutput("[ViewState Editor] Result: No __VIEWSTATE found in response.");
        return null;
    }

    var analysis = analyzeViewState(viewState);
    var viewStateGenerator = extractHiddenField(resp.body, "__VIEWSTATEGENERATOR");
    var eventValidation = extractHiddenField(resp.body, "__EVENTVALIDATION");

    callbacks.printOutput("[ViewState Editor] ViewState found:");
    callbacks.printOutput("  Base64 size: " + analysis.size + " chars");
    callbacks.printOutput("  Decoded size: " + analysis.decodedSize + " bytes");
    callbacks.printOutput("  Version: " + analysis.version);
    callbacks.printOutput("  MAC protection: " + (analysis.hasMac ? "Likely enabled" : "Possibly DISABLED"));

    if (viewStateGenerator) {
        callbacks.printOutput("  __VIEWSTATEGENERATOR: " + viewStateGenerator);
    }
    if (eventValidation) {
        callbacks.printOutput("  __EVENTVALIDATION: present (" + eventValidation.length + " chars)");
    }

    if (analysis.readable) {
        callbacks.printOutput("  Readable strings: " + analysis.readable);
    }

    // Show first 200 chars of base64
    callbacks.printOutput("  Raw (first 200): " + viewState.substring(0, 200));

    // Check for sensitive data in readable strings
    var sensitivePatterns = ["password", "secret", "connection", "server=", "database", "user id", "pwd"];
    var readableLower = analysis.readable.toLowerCase();
    for (var s = 0; s < sensitivePatterns.length; s++) {
        if (readableLower.indexOf(sensitivePatterns[s]) !== -1) {
            callbacks.printOutput("[ViewState Editor] FINDING: Sensitive data in ViewState: '" + sensitivePatterns[s] + "' found");
            helpers.reportFinding(
                "Sensitive Data in ViewState",
                "medium",
                "The ViewState at " + targetURL + " contains potentially sensitive data (keyword: '" +
                sensitivePatterns[s] + "'). Readable strings: " + analysis.readable.substring(0, 300),
                targetURL
            );
        }
    }

    if (!analysis.hasMac) {
        callbacks.printOutput("[ViewState Editor] WARNING: MAC appears DISABLED — this is a deserialization risk.");
        helpers.reportFinding(
            "ViewState MAC Validation Disabled",
            "high",
            "The ViewState at " + targetURL + " appears to lack MAC validation. " +
            "This allows an attacker to tamper with ViewState data, potentially leading to " +
            "remote code execution via deserialization attacks (CVE-2020-0688).",
            targetURL
        );
    }

    callbacks.printOutput("[ViewState Editor] === ViewState analysis complete ===\n");
    return null;
});

callbacks.addContextMenuItem("Detect ViewState Vulnerabilities", "test-vuln");
callbacks.registerContextMenuHandler("test-vuln", function(targetURL, requestData) {
    callbacks.printOutput("\n[ViewState Editor] === Testing ViewState Vulnerabilities at " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "POST";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    // First fetch page to get ViewState
    callbacks.printOutput("[ViewState Editor] Fetching page to extract ViewState...");
    var pageResp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!pageResp || !pageResp.body) {
        callbacks.printOutput("[ViewState Editor] Result: Could not fetch page.");
        return null;
    }

    var viewState = extractHiddenField(pageResp.body, "__VIEWSTATE");
    var eventValidation = extractHiddenField(pageResp.body, "__EVENTVALIDATION");
    var viewStateGenerator = extractHiddenField(pageResp.body, "__VIEWSTATEGENERATOR");

    if (!viewState) {
        callbacks.printOutput("[ViewState Editor] Result: No __VIEWSTATE in response.");
        return null;
    }

    var analysis = analyzeViewState(viewState);
    callbacks.printOutput("[ViewState Editor] ViewState: " + analysis.size + " chars, MAC: " + (analysis.hasMac ? "likely" : "DISABLED"));

    var findings = 0;

    // Test 1: Send tampered ViewState — change a few bytes
    callbacks.printOutput("[ViewState Editor] Test 1: Sending tampered ViewState...");
    var tamperedVS = viewState;
    if (tamperedVS.length > 10) {
        // Modify a character in the middle
        var mid = Math.floor(tamperedVS.length / 2);
        var c = tamperedVS.charAt(mid);
        var replacement = (c === "A") ? "B" : "A";
        tamperedVS = tamperedVS.substring(0, mid) + replacement + tamperedVS.substring(mid + 1);
    }

    var tamperedBody = "__VIEWSTATE=" + helpers.urlEncode(tamperedVS);
    if (eventValidation) {
        tamperedBody += "&__EVENTVALIDATION=" + helpers.urlEncode(eventValidation);
    }
    if (viewStateGenerator) {
        tamperedBody += "&__VIEWSTATEGENERATOR=" + helpers.urlEncode(viewStateGenerator);
    }

    var tamperedHeaders = {};
    var hKeys = Object.keys(headers);
    for (var hk = 0; hk < hKeys.length; hk++) {
        tamperedHeaders[hKeys[hk]] = headers[hKeys[hk]];
    }
    tamperedHeaders["Content-Type"] = "application/x-www-form-urlencoded";

    var tamperedResp = helpers.makeHttpRequest("POST", targetURL, tamperedHeaders, tamperedBody);
    if (tamperedResp && tamperedResp.status) {
        callbacks.printOutput("[ViewState Editor] Tampered ViewState response: HTTP " + tamperedResp.status);

        if (tamperedResp.status >= 200 && tamperedResp.status < 400) {
            callbacks.printOutput("[ViewState Editor] FINDING: Server accepted tampered ViewState!");
            helpers.reportFinding(
                "ViewState Tampering Accepted (No MAC Validation)",
                "high",
                "The server at " + targetURL + " accepted a tampered __VIEWSTATE value (HTTP " +
                tamperedResp.status + "). MAC validation is not enforced, allowing ViewState " +
                "manipulation and potential deserialization attacks.",
                targetURL
            );
            findings++;
        } else if (tamperedResp.body && tamperedResp.body.indexOf("validation of viewstate MAC failed") !== -1) {
            callbacks.printOutput("[ViewState Editor] MAC validation enforced — tampering rejected.");
        } else {
            callbacks.printOutput("[ViewState Editor] Rejected (HTTP " + tamperedResp.status + ") — MAC may be enforced.");
        }
    }

    // Test 2: Send empty ViewState
    callbacks.printOutput("[ViewState Editor] Test 2: Sending empty ViewState...");
    var emptyBody = "__VIEWSTATE=";
    if (eventValidation) {
        emptyBody += "&__EVENTVALIDATION=" + helpers.urlEncode(eventValidation);
    }

    var emptyResp = helpers.makeHttpRequest("POST", targetURL, tamperedHeaders, emptyBody);
    if (emptyResp && emptyResp.status) {
        callbacks.printOutput("[ViewState Editor] Empty ViewState response: HTTP " + emptyResp.status);
        if (emptyResp.status >= 200 && emptyResp.status < 400) {
            callbacks.printOutput("[ViewState Editor] FINDING: Server accepted empty ViewState!");
            findings++;
        }
    }

    // Test 3: Send ViewState without __EVENTVALIDATION
    if (eventValidation) {
        callbacks.printOutput("[ViewState Editor] Test 3: Sending without __EVENTVALIDATION...");
        var noEVBody = "__VIEWSTATE=" + helpers.urlEncode(viewState);
        var noEVResp = helpers.makeHttpRequest("POST", targetURL, tamperedHeaders, noEVBody);
        if (noEVResp && noEVResp.status) {
            callbacks.printOutput("[ViewState Editor] No EventValidation response: HTTP " + noEVResp.status);
            if (noEVResp.status >= 200 && noEVResp.status < 400) {
                callbacks.printOutput("[ViewState Editor] FINDING: Server accepted request without __EVENTVALIDATION!");
                helpers.reportFinding(
                    "EventValidation Not Required",
                    "medium",
                    "The server at " + targetURL + " accepted a POST without __EVENTVALIDATION (HTTP " +
                    noEVResp.status + "). Event validation should be enforced to prevent parameter injection.",
                    targetURL
                );
                findings++;
            }
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[ViewState Editor] Result: ViewState protections appear to be in place.");
    } else {
        callbacks.printOutput("[ViewState Editor] Result: " + findings + " ViewState vulnerability(s) found.");
    }
    callbacks.printOutput("[ViewState Editor] === ViewState vulnerability test complete ===\n");
    return null;
});

callbacks.printOutput("[ViewState Editor] Extension loaded — detecting and analyzing .NET ViewState");
