// ViewState Editor — .NET ViewState detection and analysis
// Detects __VIEWSTATE, __VIEWSTATEGENERATOR, __EVENTVALIDATION in responses,
// attempts base64 decode, checks MAC validation status.

registerExtenderCallbacks({
    extensionName: "ViewState Editor",
    extensionDescription: "Detects and analyzes .NET ViewState: base64 decode, MAC validation check, structure analysis",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

// Extract hidden field value from HTML
function extractHiddenField(body, fieldName) {
    // Match: <input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="..." />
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

// Try to determine if ViewState has MAC protection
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

        // ViewState v2 starts with 0xFF 0x01 (or similar markers)
        if (decoded.length > 2) {
            var firstByte = decoded.charCodeAt(0);
            if (firstByte === 255) {
                result.version = "v2 (ASP.NET 2.0+)";
            } else {
                result.version = "v1 (ASP.NET 1.x)";
            }
        }

        // Check for MAC — ViewState with MAC typically has a 20-byte HMAC-SHA1 or 32-byte HMAC-SHA256 at the end
        // A rough heuristic: if the decoded data ends with non-printable bytes that look like a hash
        if (decoded.length > 20) {
            var tail = decoded.substring(decoded.length - 20);
            var nonPrintable = 0;
            for (var t = 0; t < tail.length; t++) {
                var code = tail.charCodeAt(t);
                if (code < 32 || code > 126) nonPrintable++;
            }
            // If most of the last 20 bytes are non-printable, likely MAC-protected
            result.hasMac = nonPrintable > 14;
        }

        // Extract readable ASCII strings from decoded ViewState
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

        // Only check HTML responses
        if (contentType.indexOf("html") === -1) return [];

        var viewStateKey = host + ":" + path;
        if (seenViewStates[viewStateKey]) return [];

        // Extract ViewState fields
        var viewState = extractHiddenField(body, "__VIEWSTATE");
        var viewStateGenerator = extractHiddenField(body, "__VIEWSTATEGENERATOR");
        var eventValidation = extractHiddenField(body, "__EVENTVALIDATION");

        if (!viewState) return [];

        seenViewStates[viewStateKey] = true;
        var issues = [];

        // Analyze the ViewState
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

        // Determine severity based on MAC status
        var severity = "info";
        var remediation = "Review ViewState contents for sensitive data. Ensure MAC validation is enabled.";

        if (!analysis.hasMac) {
            severity = "medium";
            remediation = "ViewState MAC validation appears DISABLED. This allows attackers to tamper with ViewState data and potentially achieve remote code execution (CVE-2020-0688). Enable MAC validation in web.config: <pages enableViewStateMac=\"true\" />";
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

        callbacks.printOutput("[ViewState Editor] ViewState found at " + path + " — MAC: " + (analysis.hasMac ? "enabled" : "DISABLED") + ", size: " + analysis.size);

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

callbacks.addContextMenuItem("Decode / Edit ViewState", "scan");
callbacks.addContextMenuItem("Test ViewState MAC Bypass", "test-mac");
callbacks.printOutput("[ViewState Editor] Extension loaded — detecting and analyzing .NET ViewState");
