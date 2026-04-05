// .NET Beautifier — .NET-specific pattern detection and active analysis
// Passive: Detects .NET error pages, stack traces, session cookies, ELMAH, trace.axd.
// Active: Probes sensitive .NET endpoints, analyzes .NET error handling.

registerExtenderCallbacks({
    extensionName: ".NET Beautifier",
    extensionDescription: "Detects .NET-specific patterns and actively probes for sensitive .NET endpoints and debug information",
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

var errorPatterns = [
    { name: "ASP.NET Detailed Error", pattern: /Server Error in .* Application/i, severity: "medium", desc: "Detailed ASP.NET error page exposed" },
    { name: ".NET Stack Trace", pattern: /at System\.[A-Za-z]+\.[A-Za-z]+/, severity: "medium", desc: "Full .NET stack trace exposed" },
    { name: ".NET Stack Trace (Line Info)", pattern: /in [a-zA-Z]:\\[^\r\n]+:line [0-9]+/, severity: "medium", desc: "Stack trace with file path and line numbers" },
    { name: ".NET Unhandled Exception", pattern: /Unhandled Exception|System\.\w+Exception/, severity: "medium", desc: "Unhandled .NET exception" },
    { name: "YSOD (Yellow Screen of Death)", pattern: /class="ysod"|Runtime Error.*Description.*An application error occurred/i, severity: "medium", desc: "ASP.NET Yellow Screen of Death" },
    { name: "SQL Exception", pattern: /System\.Data\.SqlClient\.SqlException|Unclosed quotation mark|Incorrect syntax near/, severity: "high", desc: "SQL exception — potential SQL injection" },
    { name: "Connection String Exposure", pattern: /Data Source=[^;]+;Initial Catalog=[^;]+|Server=[^;]+;Database=[^;]+/i, severity: "high", desc: "Database connection string exposed" },
    { name: "ASP.NET Version Disclosure", pattern: /ASP\.NET Version:[0-9]+\.[0-9]+\.[0-9]+/i, severity: "info", desc: "ASP.NET version disclosed" }
];

var sensitiveEndpoints = [
    { path: "/elmah.axd", name: "ELMAH Error Log", severity: "high", desc: "Reveals application errors, stack traces, and request data" },
    { path: "/trace.axd", name: "ASP.NET Trace", severity: "high", desc: "Reveals request/response details, session data, application state" },
    { path: "/webresource.axd", name: "WebResource Handler", severity: "info", desc: ".NET WebResource handler" },
    { path: "/scriptresource.axd", name: "ScriptResource Handler", severity: "info", desc: ".NET ScriptResource handler" },
    { path: "/handler.ashx", name: "ASHX Handler", severity: "info", desc: "Generic .NET handler" }
];

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url).toLowerCase();

        if (req.headers) {
            var cookie = getHeader(req.headers, "Cookie") || "";
            var cookieLower = cookie.toLowerCase();

            if (cookieLower.indexOf("asp.net_sessionid") !== -1) {
                var sessKey = host + ":aspnet_session";
                if (!seenFindings[sessKey]) {
                    seenFindings[sessKey] = true;
                    callbacks.printOutput("[.NET Beautifier] ASP.NET_SessionId cookie on " + host);
                }
            }

            if (cookieLower.indexOf(".aspxauth") !== -1) {
                var authKey = host + ":aspxauth";
                if (!seenFindings[authKey]) {
                    seenFindings[authKey] = true;
                    callbacks.printOutput("[.NET Beautifier] .ASPXAUTH cookie on " + host + " — test for cookie manipulation");
                }
            }
        }

        for (var ep = 0; ep < sensitiveEndpoints.length; ep++) {
            var endpoint = sensitiveEndpoints[ep];
            if (path.indexOf(endpoint.path) !== -1) {
                var epKey = host + ":endpoint:" + endpoint.path;
                if (!seenFindings[epKey]) {
                    seenFindings[epKey] = true;
                    callbacks.printOutput("[.NET Beautifier] Sensitive .NET endpoint: " + endpoint.name + " at " + url);
                }
            }
        }
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url) return;
        if (!resp) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var body = resp.body || "";

        var xPoweredBy = getHeader(resp.headers, "X-Powered-By") || "";
        var xAspNet = getHeader(resp.headers, "X-AspNet-Version") || "";
        var xAspNetMvc = getHeader(resp.headers, "X-AspNetMvc-Version") || "";

        if (xAspNet || xAspNetMvc || xPoweredBy.indexOf("ASP.NET") !== -1) {
            var versionKey = host + ":dotnet_version";
            if (!seenFindings[versionKey]) {
                seenFindings[versionKey] = true;
                var versions = [];
                if (xAspNet) versions.push("ASP.NET " + xAspNet);
                if (xAspNetMvc) versions.push("MVC " + xAspNetMvc);
                if (xPoweredBy) versions.push("X-Powered-By: " + xPoweredBy);
                callbacks.printOutput("[.NET Beautifier] .NET platform on " + host + ": " + versions.join(", "));
            }
        }

        if (body.length > 100 && (resp.status >= 400 || body.indexOf("Exception") !== -1 || body.indexOf("Server Error") !== -1)) {
            for (var e = 0; e < errorPatterns.length; e++) {
                var ep2 = errorPatterns[e];
                ep2.pattern.lastIndex = 0;
                var match = ep2.pattern.exec(body);
                if (match) {
                    var errKey = host + ":error:" + ep2.name + ":" + path;
                    if (!seenFindings[errKey]) {
                        seenFindings[errKey] = true;

                        var matchIdx = body.indexOf(match[0]);
                        var contextStart = matchIdx > 100 ? matchIdx - 100 : 0;
                        var contextEnd = matchIdx + match[0].length + 200;
                        if (contextEnd > body.length) contextEnd = body.length;
                        var context = body.substring(contextStart, contextEnd).replace(/[\r\n]+/g, " ").replace(/\s+/g, " ");

                        callbacks.printOutput("[.NET Beautifier] " + ep2.name + " at " + url + " [" + ep2.severity.toUpperCase() + "]" +
                            "\n  " + ep2.desc + "\n  Context: " + context.substring(0, 200));
                    }
                }
            }
        }

        var pathLower = path.toLowerCase();
        for (var s = 0; s < sensitiveEndpoints.length; s++) {
            var se = sensitiveEndpoints[s];
            if (pathLower.indexOf(se.path) !== -1 && resp.status === 200) {
                var respKey = host + ":endpoint_ok:" + se.path;
                if (!seenFindings[respKey]) {
                    seenFindings[respKey] = true;
                    callbacks.printOutput("[.NET Beautifier] ACCESSIBLE: " + se.name + " returned 200 at " + url + " — " + se.desc);
                }
            }
        }

        if (body.indexOf("customErrors mode") !== -1 || body.indexOf("Custom error module") !== -1) {
            var customErrKey = host + ":customerrors";
            if (!seenFindings[customErrKey]) {
                seenFindings[customErrKey] = true;
                callbacks.printOutput("[.NET Beautifier] Custom errors DISABLED on " + host);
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
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Analyze .NET Response", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[.NET Beautifier] === Analyzing .NET at " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var baseUrl = getBaseUrl(targetURL);
    var findings = 0;

    // Fetch the target
    callbacks.printOutput("[.NET Beautifier] Fetching target URL...");
    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (!resp || !resp.status) {
        callbacks.printOutput("[.NET Beautifier] Result: Could not reach target.");
        return null;
    }

    callbacks.printOutput("[.NET Beautifier] Response: HTTP " + resp.status);

    // Check .NET headers
    if (resp.headers) {
        var dotNetHeaders = [
            "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"
        ];
        for (var dh = 0; dh < dotNetHeaders.length; dh++) {
            var val = getHeader(resp.headers, dotNetHeaders[dh]);
            if (val) {
                callbacks.printOutput("[.NET Beautifier] " + dotNetHeaders[dh] + ": " + val);
                findings++;
            }
        }
    }

    // Check body for .NET errors
    if (resp.body) {
        for (var e = 0; e < errorPatterns.length; e++) {
            errorPatterns[e].pattern.lastIndex = 0;
            if (errorPatterns[e].pattern.test(resp.body)) {
                callbacks.printOutput("[.NET Beautifier] FINDING: " + errorPatterns[e].name + " — " + errorPatterns[e].desc);
                helpers.reportFinding(
                    ".NET " + errorPatterns[e].name,
                    errorPatterns[e].severity,
                    errorPatterns[e].desc + " detected at " + targetURL,
                    targetURL
                );
                findings++;
            }
        }
    }

    // Probe sensitive .NET endpoints
    callbacks.printOutput("[.NET Beautifier] Probing sensitive .NET endpoints...");
    for (var s = 0; s < sensitiveEndpoints.length; s++) {
        var se = sensitiveEndpoints[s];
        var probeUrl = baseUrl + se.path;
        callbacks.printOutput("[.NET Beautifier] Checking: " + probeUrl);
        var probeResp = helpers.makeHttpRequest("GET", probeUrl, headers, "");

        if (probeResp && probeResp.status === 200 && probeResp.body && probeResp.body.length > 50) {
            callbacks.printOutput("[.NET Beautifier] FINDING: " + se.name + " ACCESSIBLE (HTTP 200, " + probeResp.body.length + " bytes)");
            helpers.reportFinding(
                "Accessible .NET Endpoint: " + se.name,
                se.severity,
                se.name + " is accessible at " + probeUrl + " (HTTP 200, " + probeResp.body.length + " bytes). " + se.desc,
                targetURL
            );
            findings++;
        } else {
            callbacks.printOutput("[.NET Beautifier]   " + (probeResp ? "HTTP " + probeResp.status : "No response"));
        }
    }

    // Probe for .NET debug endpoints
    var debugEndpoints = [
        { path: "/web.config", name: "web.config" },
        { path: "/Web.config", name: "Web.config" },
        { path: "/applicationhost.config", name: "applicationhost.config" },
        { path: "/__browserLink", name: "Browser Link (debug)" },
        { path: "/_framework/blazor.boot.json", name: "Blazor config" }
    ];

    for (var d = 0; d < debugEndpoints.length; d++) {
        var debugUrl = baseUrl + debugEndpoints[d].path;
        var debugResp = helpers.makeHttpRequest("GET", debugUrl, headers, "");
        if (debugResp && debugResp.status === 200 && debugResp.body && debugResp.body.length > 20) {
            callbacks.printOutput("[.NET Beautifier] FINDING: " + debugEndpoints[d].name + " accessible at " + debugEndpoints[d].path);
            helpers.reportFinding(
                "Accessible .NET Config: " + debugEndpoints[d].name,
                "high",
                debugEndpoints[d].name + " is accessible at " + debugUrl + " (HTTP 200). This may expose configuration details.",
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[.NET Beautifier] Result: No .NET-specific issues detected.");
    } else {
        callbacks.printOutput("[.NET Beautifier] Result: " + findings + " .NET finding(s).");
    }
    callbacks.printOutput("[.NET Beautifier] === .NET analysis complete ===\n");
    return null;
});

callbacks.printOutput("[.NET Beautifier] Extension loaded — detecting .NET-specific patterns and vulnerabilities");
