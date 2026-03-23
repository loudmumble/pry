// .NET Beautifier — .NET-specific pattern detection
// Detects .NET error pages, stack traces, session cookies, ELMAH pages,
// trace.axd endpoints, and other .NET-specific indicators.

registerExtenderCallbacks({
    extensionName: ".NET Beautifier",
    extensionDescription: "Detects .NET-specific patterns: error pages, stack traces, session cookies, ELMAH, trace.axd endpoints",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

// .NET error page patterns with severity
var errorPatterns = [
    {
        name: "ASP.NET Detailed Error",
        pattern: /Server Error in .* Application/i,
        severity: "medium",
        desc: "Detailed ASP.NET error page exposed — may reveal file paths, code, and configuration"
    },
    {
        name: ".NET Stack Trace",
        pattern: /at System\.[A-Za-z]+\.[A-Za-z]+/,
        severity: "medium",
        desc: "Full .NET stack trace exposed — reveals internal class names, methods, and file paths"
    },
    {
        name: ".NET Stack Trace (Line Info)",
        pattern: /in [a-zA-Z]:\\[^\r\n]+:line [0-9]+/,
        severity: "medium",
        desc: "Stack trace with file path and line numbers — reveals source code structure"
    },
    {
        name: ".NET Unhandled Exception",
        pattern: /Unhandled Exception|System\.\w+Exception/,
        severity: "medium",
        desc: "Unhandled .NET exception — reveals exception type and potentially sensitive details"
    },
    {
        name: "YSOD (Yellow Screen of Death)",
        pattern: /class="ysod"|Runtime Error.*Description.*An application error occurred/i,
        severity: "medium",
        desc: "ASP.NET Yellow Screen of Death — full error details exposed"
    },
    {
        name: "SQL Exception",
        pattern: /System\.Data\.SqlClient\.SqlException|Unclosed quotation mark|Incorrect syntax near/,
        severity: "high",
        desc: "SQL exception in .NET — potential SQL injection vulnerability"
    },
    {
        name: "Connection String Exposure",
        pattern: /Data Source=[^;]+;Initial Catalog=[^;]+|Server=[^;]+;Database=[^;]+/i,
        severity: "high",
        desc: "Database connection string exposed in error — contains server and database names"
    },
    {
        name: "ASP.NET Version Disclosure",
        pattern: /ASP\.NET Version:[0-9]+\.[0-9]+\.[0-9]+/i,
        severity: "info",
        desc: "ASP.NET version number disclosed in error page"
    }
];

// Sensitive .NET endpoints
var sensitiveEndpoints = [
    { path: "/elmah.axd", name: "ELMAH Error Log", severity: "high", desc: "ELMAH error logging endpoint exposed — reveals application errors, stack traces, and request data" },
    { path: "/trace.axd", name: "ASP.NET Trace", severity: "high", desc: "ASP.NET trace endpoint exposed — reveals request/response details, session data, and application state" },
    { path: "/webresource.axd", name: "WebResource Handler", severity: "info", desc: ".NET WebResource handler detected" },
    { path: "/scriptresource.axd", name: "ScriptResource Handler", severity: "info", desc: ".NET ScriptResource handler detected" },
    { path: "/handler.ashx", name: "ASHX Handler", severity: "info", desc: "Generic .NET handler detected" }
];

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url).toLowerCase();

        // Detect .NET session cookies
        if (req.headers) {
            var cookie = getHeader(req.headers, "Cookie") || "";
            var cookieLower = cookie.toLowerCase();

            if (cookieLower.indexOf("asp.net_sessionid") !== -1) {
                var sessKey = host + ":aspnet_session";
                if (!seenFindings[sessKey]) {
                    seenFindings[sessKey] = true;
                    callbacks.printOutput("[.NET Beautifier] ASP.NET_SessionId cookie detected on " + host + " — .NET session management in use");
                }
            }

            if (cookieLower.indexOf(".aspxauth") !== -1) {
                var authKey = host + ":aspxauth";
                if (!seenFindings[authKey]) {
                    seenFindings[authKey] = true;
                    callbacks.printOutput("[.NET Beautifier] .ASPXAUTH forms authentication cookie on " + host + " — test for cookie manipulation and replay");
                }
            }
        }

        // Detect sensitive .NET endpoints being requested
        for (var ep = 0; ep < sensitiveEndpoints.length; ep++) {
            var endpoint = sensitiveEndpoints[ep];
            if (path.indexOf(endpoint.path) !== -1) {
                var epKey = host + ":endpoint:" + endpoint.path;
                if (!seenFindings[epKey]) {
                    seenFindings[epKey] = true;
                    callbacks.printOutput("[.NET Beautifier] Sensitive .NET endpoint accessed: " + endpoint.name + " at " + url);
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

        // Detect .NET platform from headers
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
                callbacks.printOutput("[.NET Beautifier] .NET platform detected on " + host + ": " + versions.join(", ") + " — remove version headers in production");
            }
        }

        // Check for .NET error patterns in response body
        if (body.length > 100 && (resp.status >= 400 || body.indexOf("Exception") !== -1 || body.indexOf("Server Error") !== -1)) {
            for (var e = 0; e < errorPatterns.length; e++) {
                var ep = errorPatterns[e];
                ep.pattern.lastIndex = 0;
                var match = ep.pattern.exec(body);
                if (match) {
                    var errKey = host + ":error:" + ep.name + ":" + path;
                    if (!seenFindings[errKey]) {
                        seenFindings[errKey] = true;

                        // Extract surrounding context
                        var matchIdx = body.indexOf(match[0]);
                        var contextStart = matchIdx > 100 ? matchIdx - 100 : 0;
                        var contextEnd = matchIdx + match[0].length + 200;
                        if (contextEnd > body.length) contextEnd = body.length;
                        var context = body.substring(contextStart, contextEnd).replace(/[\r\n]+/g, " ").replace(/\s+/g, " ");

                        callbacks.printOutput("[.NET Beautifier] " + ep.name + " at " + url + " [" + ep.severity.toUpperCase() + "]" +
                            "\n  " + ep.desc +
                            "\n  Context: " + context.substring(0, 200));
                    }
                }
            }
        }

        // Check for sensitive .NET endpoint responses that returned 200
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

        // Detect .NET custom error mode disabled
        if (body.indexOf("customErrors mode") !== -1 || body.indexOf("Custom error module") !== -1) {
            var customErrKey = host + ":customerrors";
            if (!seenFindings[customErrKey]) {
                seenFindings[customErrKey] = true;
                callbacks.printOutput("[.NET Beautifier] Custom errors appear DISABLED on " + host + " — detailed error messages exposed to users");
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

callbacks.addContextMenuItem("Analyze .NET Response", "scan");
callbacks.addContextMenuItem("Detect .NET Vulnerabilities", "test-dotnet");
callbacks.addContextMenuItem("Beautify ViewState / YSOSERIAL", "beautify");
callbacks.printOutput("[.NET Beautifier] Extension loaded — detecting .NET-specific patterns and vulnerabilities");
