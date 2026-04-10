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

// ========== TEST MAC VALIDATION ==========

callbacks.addContextMenuItem("Test ViewState MAC Validation", "test-mac");
callbacks.registerContextMenuHandler("test-mac", function(targetURL, requestData) {
    callbacks.printOutput("\n[ViewState Editor] === Testing ViewState MAC Validation at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    // Step 1: Fetch page to get ViewState
    callbacks.printOutput("[ViewState Editor] Fetching page to extract ViewState...");
    var pageResp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!pageResp || !pageResp.body) {
        callbacks.printOutput("[ViewState Editor] Result: Could not fetch page.");
        return null;
    }

    var viewState = extractHiddenField(pageResp.body, "__VIEWSTATE");
    if (!viewState) {
        callbacks.printOutput("[ViewState Editor] Result: No __VIEWSTATE in response.");
        return null;
    }

    var eventValidation = extractHiddenField(pageResp.body, "__EVENTVALIDATION");
    var viewStateGenerator = extractHiddenField(pageResp.body, "__VIEWSTATEGENERATOR");
    var analysis = analyzeViewState(viewState);

    callbacks.printOutput("[ViewState Editor] ViewState found: " + analysis.size + " chars, MAC: " + (analysis.hasMac ? "likely" : "possibly disabled"));

    var findings = 0;
    var postHeaders = {};
    var hKeys = Object.keys(headers);
    for (var hk = 0; hk < hKeys.length; hk++) {
        postHeaders[hKeys[hk]] = headers[hKeys[hk]];
    }
    postHeaders["Content-Type"] = "application/x-www-form-urlencoded";

    // Test 1: Send original ViewState (control)
    callbacks.printOutput("[ViewState Editor] Test 1: Sending original ViewState (control)...");
    var controlBody = "__VIEWSTATE=" + helpers.urlEncode(viewState);
    if (eventValidation) {
        controlBody = controlBody + "&__EVENTVALIDATION=" + helpers.urlEncode(eventValidation);
    }
    if (viewStateGenerator) {
        controlBody = controlBody + "&__VIEWSTATEGENERATOR=" + helpers.urlEncode(viewStateGenerator);
    }

    var controlResp = helpers.makeHttpRequest("POST", targetURL, postHeaders, controlBody);
    var controlStatus = controlResp ? controlResp.status : 0;
    var controlLen = (controlResp && controlResp.body) ? controlResp.body.length : 0;
    callbacks.printOutput("[ViewState Editor] Control: HTTP " + controlStatus + " (" + controlLen + " bytes)");

    // Test 2: Modify a single byte in the middle of the ViewState
    callbacks.printOutput("[ViewState Editor] Test 2: Single-byte modification in ViewState...");
    var modifiedVS = viewState;
    if (modifiedVS.length > 20) {
        var pos = Math.floor(modifiedVS.length / 2);
        var origChar = modifiedVS.charAt(pos);
        var newChar = (origChar === "A") ? "B" : "A";
        modifiedVS = modifiedVS.substring(0, pos) + newChar + modifiedVS.substring(pos + 1);
    }

    var modBody = "__VIEWSTATE=" + helpers.urlEncode(modifiedVS);
    if (eventValidation) {
        modBody = modBody + "&__EVENTVALIDATION=" + helpers.urlEncode(eventValidation);
    }
    if (viewStateGenerator) {
        modBody = modBody + "&__VIEWSTATEGENERATOR=" + helpers.urlEncode(viewStateGenerator);
    }

    var modResp = helpers.makeHttpRequest("POST", targetURL, postHeaders, modBody);
    var modStatus = modResp ? modResp.status : 0;
    var modLen = (modResp && modResp.body) ? modResp.body.length : 0;
    callbacks.printOutput("[ViewState Editor] Modified: HTTP " + modStatus + " (" + modLen + " bytes)");

    if (modStatus >= 200 && modStatus < 400 && controlStatus >= 200 && controlStatus < 400) {
        var lenDiff = Math.abs(modLen - controlLen);
        if (lenDiff < 200) {
            callbacks.printOutput("[ViewState Editor] CRITICAL: Modified ViewState was ACCEPTED (same status and similar size).");
            callbacks.printOutput("[ViewState Editor] MAC validation is NOT enforced — deserialization attacks are possible.");
            helpers.reportFinding(
                "ViewState MAC Validation Not Enforced",
                "high",
                "The server at " + targetURL + " accepted a modified __VIEWSTATE value. " +
                "Control: HTTP " + controlStatus + " (" + controlLen + " bytes), " +
                "Modified: HTTP " + modStatus + " (" + modLen + " bytes). " +
                "MAC validation is not enforced. An attacker can craft arbitrary ViewState payloads, " +
                "potentially leading to Remote Code Execution via .NET deserialization (CVE-2020-0688). " +
                "Enable <pages enableViewStateMac=\"true\" /> in web.config.",
                targetURL
            );
            findings++;
        }
    } else if (modResp && modResp.body) {
        var modBodyLower = modResp.body.toLowerCase();
        if (modBodyLower.indexOf("validation of viewstate mac failed") !== -1 ||
            modBodyLower.indexOf("viewstate mac") !== -1 ||
            modBodyLower.indexOf("invalid viewstate") !== -1) {
            callbacks.printOutput("[ViewState Editor] GOOD: MAC validation is enforced — server rejected modified ViewState.");
        } else if (modStatus === 500) {
            callbacks.printOutput("[ViewState Editor] Server returned 500 — MAC validation likely enforced (or other error).");
        }
    }

    // Test 3: Truncate the MAC portion (last 20 bytes of decoded are typically the HMAC)
    callbacks.printOutput("[ViewState Editor] Test 3: Truncated ViewState (remove potential MAC suffix)...");
    if (viewState.length > 40) {
        // Remove last ~28 base64 characters (roughly 20 bytes of HMAC-SHA1)
        var truncatedVS = viewState.substring(0, viewState.length - 28);
        // Ensure valid base64 padding
        while (truncatedVS.length % 4 !== 0) {
            truncatedVS = truncatedVS + "=";
        }

        var truncBody = "__VIEWSTATE=" + helpers.urlEncode(truncatedVS);
        if (eventValidation) {
            truncBody = truncBody + "&__EVENTVALIDATION=" + helpers.urlEncode(eventValidation);
        }

        var truncResp = helpers.makeHttpRequest("POST", targetURL, postHeaders, truncBody);
        var truncStatus = truncResp ? truncResp.status : 0;
        callbacks.printOutput("[ViewState Editor] Truncated: HTTP " + truncStatus);

        if (truncStatus >= 200 && truncStatus < 400) {
            callbacks.printOutput("[ViewState Editor] CRITICAL: Truncated ViewState accepted — MAC is not validated.");
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[ViewState Editor] Result: MAC validation appears to be enforced.");
    } else {
        callbacks.printOutput("[ViewState Editor] Result: " + findings + " MAC validation issue(s) found.");
    }
    callbacks.printOutput("[ViewState Editor] === MAC validation test complete ===\n");
    return null;
});

// ========== DETECT GADGET CHAINS ==========

callbacks.addContextMenuItem("Detect .NET Gadget Chains", "detect-gadgets");
callbacks.registerContextMenuHandler("detect-gadgets", function(targetURL, requestData) {
    callbacks.printOutput("\n[ViewState Editor] === Detecting .NET Gadget Chain Indicators at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    callbacks.printOutput("[ViewState Editor] Fetching page to extract and analyze ViewState...");
    var pageResp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!pageResp || !pageResp.body) {
        callbacks.printOutput("[ViewState Editor] Result: Could not fetch page.");
        return null;
    }

    var viewState = extractHiddenField(pageResp.body, "__VIEWSTATE");
    if (!viewState) {
        callbacks.printOutput("[ViewState Editor] Result: No __VIEWSTATE in response.");
        return null;
    }

    var analysis = analyzeViewState(viewState);
    callbacks.printOutput("[ViewState Editor] ViewState: " + analysis.size + " chars, " + analysis.decodedSize + " bytes decoded.");
    callbacks.printOutput("[ViewState Editor] Version: " + analysis.version);

    // Known .NET gadget chain type indicators
    var gadgetIndicators = [
        {
            name: "ObjectDataProvider",
            patterns: ["ObjectDataProvider", "System.Windows.Data.ObjectDataProvider"],
            risk: "critical",
            desc: "ObjectDataProvider can invoke arbitrary methods — commonly used in ysoserial.net payloads"
        },
        {
            name: "TypeConfuseDelegate",
            patterns: ["TypeConfuseDelegate", "System.Delegate", "System.Comparison"],
            risk: "critical",
            desc: "TypeConfuseDelegate allows arbitrary delegate invocation — ysoserial.net TypeConfuseDelegate gadget"
        },
        {
            name: "PSObject (PowerShell)",
            patterns: ["PSObject", "System.Management.Automation", "PowerShell"],
            risk: "critical",
            desc: "PSObject gadget chain invokes PowerShell — remote code execution via deserialization"
        },
        {
            name: "ActivitySurrogateSelector",
            patterns: ["ActivitySurrogateSelector", "System.Workflow", "System.Activities"],
            risk: "high",
            desc: "Workflow Activity gadget for .NET 4.x deserialization attacks"
        },
        {
            name: "WindowsIdentity",
            patterns: ["WindowsIdentity", "System.Security.Claims.ClaimsIdentity"],
            risk: "high",
            desc: "WindowsIdentity gadget — used for token impersonation in deserialization chains"
        },
        {
            name: "TextFormattingRunProperties",
            patterns: ["TextFormattingRunProperties", "Microsoft.VisualStudio.Text"],
            risk: "critical",
            desc: "TextFormattingRunProperties RCE gadget — executes XAML payloads"
        },
        {
            name: "DataSet/DataTable",
            patterns: ["System.Data.DataSet", "System.Data.DataTable", "DataSet"],
            risk: "medium",
            desc: "DataSet/DataTable can be deserialized with attacker-controlled schema"
        },
        {
            name: "BinaryFormatter",
            patterns: ["BinaryFormatter", "System.Runtime.Serialization.Formatters.Binary"],
            risk: "high",
            desc: "BinaryFormatter is inherently unsafe — any data deserialized with it is exploitable"
        },
        {
            name: "LosFormatter",
            patterns: ["LosFormatter", "System.Web.UI.LosFormatter"],
            risk: "high",
            desc: "LosFormatter is used internally by ViewState — if MAC disabled, gadget chains apply directly"
        },
        {
            name: "SoapFormatter",
            patterns: ["SoapFormatter", "System.Runtime.Serialization.Formatters.Soap"],
            risk: "high",
            desc: "SoapFormatter deserialization — XML-based attack surface"
        }
    ];

    var decodedContent = analysis.decoded || "";
    var readableContent = analysis.readable || "";
    var searchContent = decodedContent + " " + readableContent;
    var findings = 0;

    callbacks.printOutput("[ViewState Editor] Scanning decoded ViewState for gadget chain indicators...");

    for (var gi = 0; gi < gadgetIndicators.length; gi++) {
        var gadget = gadgetIndicators[gi];
        var found = false;
        var matchedPattern = "";

        for (var gp = 0; gp < gadget.patterns.length; gp++) {
            if (searchContent.indexOf(gadget.patterns[gp]) !== -1) {
                found = true;
                matchedPattern = gadget.patterns[gp];
                break;
            }
        }

        if (found) {
            callbacks.printOutput("[ViewState Editor] FINDING: " + gadget.name + " indicator found (matched: '" + matchedPattern + "')");
            callbacks.printOutput("  Risk: " + gadget.risk + " — " + gadget.desc);
            helpers.reportFinding(
                ".NET Gadget Chain Indicator: " + gadget.name,
                gadget.risk,
                "The ViewState at " + targetURL + " contains the string '" + matchedPattern + "', " +
                "which indicates the presence of " + gadget.name + " types. " + gadget.desc + ". " +
                "If MAC validation is disabled, this ViewState may be exploitable for Remote Code Execution " +
                "using tools like ysoserial.net.",
                targetURL
            );
            findings++;
        }
    }

    // Also check for framework version indicators
    callbacks.printOutput("\n[ViewState Editor] Checking for .NET framework indicators...");
    var frameworkIndicators = [
        { pattern: "System.Web, Version=4", name: ".NET Framework 4.x" },
        { pattern: "System.Web, Version=2", name: ".NET Framework 2.x" },
        { pattern: "Microsoft.AspNet", name: "ASP.NET MVC" },
        { pattern: "mscorlib", name: ".NET Core/Framework" },
        { pattern: "Telerik", name: "Telerik UI (CVE-2019-18935 target)" },
        { pattern: "DevExpress", name: "DevExpress components" }
    ];

    for (var fi = 0; fi < frameworkIndicators.length; fi++) {
        if (searchContent.indexOf(frameworkIndicators[fi].pattern) !== -1) {
            callbacks.printOutput("[ViewState Editor] Framework: " + frameworkIndicators[fi].name + " detected");
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[ViewState Editor] No known gadget chain indicators found in ViewState data.");
        callbacks.printOutput("[ViewState Editor] Note: Gadget chains may still be injectable if MAC is disabled.");
    } else {
        callbacks.printOutput("[ViewState Editor] " + findings + " gadget chain indicator(s) found — investigate exploitability.");
    }
    callbacks.printOutput("[ViewState Editor] === Gadget chain detection complete ===\n");
    return null;
});

// ========== ANALYZE __VIEWSTATEGENERATOR ==========

callbacks.addContextMenuItem("Analyze __VIEWSTATEGENERATOR", "analyze-generator");
callbacks.registerContextMenuHandler("analyze-generator", function(targetURL, requestData) {
    callbacks.printOutput("\n[ViewState Editor] === Analyzing __VIEWSTATEGENERATOR at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};

    callbacks.printOutput("[ViewState Editor] Fetching page...");
    var pageResp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!pageResp || !pageResp.body) {
        callbacks.printOutput("[ViewState Editor] Result: Could not fetch page.");
        return null;
    }

    var generator = extractHiddenField(pageResp.body, "__VIEWSTATEGENERATOR");
    if (!generator) {
        callbacks.printOutput("[ViewState Editor] No __VIEWSTATEGENERATOR field found.");
        callbacks.printOutput("[ViewState Editor] This may indicate a non-standard ASP.NET configuration or a newer framework version.");
        return null;
    }

    callbacks.printOutput("[ViewState Editor] __VIEWSTATEGENERATOR value: " + generator);

    // The generator value is a hash of the page's virtual path
    // It is a 8-character hex string derived from a CRC32-like algorithm
    var isHex = /^[0-9A-Fa-f]{8}$/.test(generator);
    callbacks.printOutput("[ViewState Editor] Format: " + (isHex ? "Standard 8-char hex (page path hash)" : "Non-standard format"));

    if (isHex) {
        // Convert to integer for analysis
        var genInt = parseInt(generator, 16);
        callbacks.printOutput("[ViewState Editor] Decimal value: " + genInt);

        // The generator is computed from the page virtual path using a specific algorithm:
        // It uses StringComparer to hash the path. Known default pages have known generators.
        var knownGenerators = {
            "CA0B0334": "Default.aspx (root default page)",
            "75BBA7D6": "/WebForm1.aspx",
            "B97B4E27": "/Login.aspx",
            "EDD8C9AE": "/Default.aspx (with /)",
            "7B2B1889": "Web.config or error page"
        };

        var knownMatch = knownGenerators[generator.toUpperCase()];
        if (knownMatch) {
            callbacks.printOutput("[ViewState Editor] Known generator: " + knownMatch);
        } else {
            callbacks.printOutput("[ViewState Editor] Generator does not match common default pages.");
        }
    }

    // Check consistency across multiple requests
    callbacks.printOutput("[ViewState Editor] Checking generator consistency...");
    var resp2 = helpers.makeHttpRequest("GET", targetURL, headers, "");
    var generator2 = (resp2 && resp2.body) ? extractHiddenField(resp2.body, "__VIEWSTATEGENERATOR") : null;

    if (generator2) {
        if (generator2 === generator) {
            callbacks.printOutput("[ViewState Editor] Generator is consistent across requests: " + generator);
        } else {
            callbacks.printOutput("[ViewState Editor] WARNING: Generator changed between requests!");
            callbacks.printOutput("[ViewState Editor] Request 1: " + generator);
            callbacks.printOutput("[ViewState Editor] Request 2: " + generator2);
            callbacks.printOutput("[ViewState Editor] This may indicate dynamic page generation or anti-CSRF measures.");
        }
    }

    // Security implications
    callbacks.printOutput("\n[ViewState Editor] Security analysis:");
    callbacks.printOutput("  The __VIEWSTATEGENERATOR value reveals the page path hash.");
    callbacks.printOutput("  Combined with a known machine key, this can be used to forge ViewState.");
    callbacks.printOutput("  If the application uses default or leaked machine keys (web.config exposure),");
    callbacks.printOutput("  an attacker can generate valid ViewState payloads for deserialization attacks.");

    helpers.reportFinding(
        "ViewState Generator Analyzed: " + generator,
        "info",
        "The __VIEWSTATEGENERATOR at " + targetURL + " has value: " + generator + ". " +
        "This is a hash of the page's virtual path and is used in ViewState MAC computation. " +
        "If the application's machine key is known or leaked (e.g., via web.config disclosure, " +
        "GitHub exposure, or default keys), this generator value combined with the machine key " +
        "can be used to forge valid ViewState payloads for deserialization attacks. " +
        "Tools: ysoserial.net --plugin ViewState --generator=" + generator,
        targetURL
    );

    callbacks.printOutput("[ViewState Editor] === __VIEWSTATEGENERATOR analysis complete ===\n");
    return null;
});

callbacks.printOutput("[ViewState Editor] Extension loaded — detecting and analyzing .NET ViewState (MAC testing, gadget chains, generator analysis)");
