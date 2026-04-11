// Tunnel Detector — HTTP tunnel server script detection (passive + active)
// Passive: Fingerprints known tunnel tools (neo-reGeorg, reGeorg, Burrow, ABPTTS, Tunna, pivotnacci)
//          in proxied responses by matching exact body strings and characteristic headers.
// Active: Probes hosts for known tunnel deployment paths and verifies live tunnel endpoints.

registerExtenderCallbacks({
    extensionName: "Tunnel Detector",
    extensionDescription: "Detects deployed HTTP tunnel server scripts (neo-reGeorg, reGeorg, Burrow, ABPTTS, Tunna, pivotnacci) and upload endpoints where tunnels could be planted",
    extensionVersion: "1.0.0",
    extensionAuthor: "Pry"
});

var seenHosts = {};
var seenUploadForms = {};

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

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

// ========== TUNNEL SIGNATURES ==========

var tunnelSignatures = [
    {
        name: "reGeorg",
        exactBodies: ["georg says, 'all seems fine'"],
        bodyContains: ["georg says"],
        paths: ["/tunnel.php", "/tunnel.aspx", "/tunnel.jsp", "/reGeorg.php",
                "/reGeorg.aspx", "/reGeorg.jsp", "/Georg.php"],
        severity: "high",
        confidence: "certain"
    },
    {
        name: "neo-reGeorg",
        exactBodies: ["nginx configuration error", "bad request", "404 not found"],
        bodyContains: ["verify hmac signature fail"],
        paths: ["/tunnel.php", "/tunnel.aspx", "/tunnel.jsp", "/tunnel.ashx",
                "/neo.php", "/neo.aspx", "/neo.jsp", "/forward.php", "/proxy.php"],
        severity: "high",
        confidence: "firm"
    },
    {
        name: "Burrow",
        exactBodies: ["nothing to see here"],
        bodyContains: [],
        requireContentType: "text/plain",
        maxBodyLen: 30,
        paths: ["/burrow", "/tunnel", "/proxy"],
        severity: "high",
        confidence: "firm"
    },
    {
        name: "ABPTTS",
        exactBodies: [],
        bodyContains: ["abptts server active", "abptts"],
        paths: ["/abptts.php", "/tunnel.py", "/tunnel.wsgi", "/abptts/server.py"],
        severity: "high",
        confidence: "firm"
    },
    {
        name: "Tunna",
        exactBodies: ["nothing here", "tunna: nothing here"],
        bodyContains: ["no target configured", "tunna"],
        paths: ["/conn.php", "/conn.aspx", "/webshell.php", "/conn.jsp"],
        severity: "high",
        confidence: "firm"
    },
    {
        name: "pivotnacci",
        exactBodies: [],
        bodyContains: [],
        responseHeaders: ["x-status"],
        paths: ["/pivot.php", "/pivot.py", "/pivot", "/shell"],
        severity: "medium",
        confidence: "tentative"
    }
];

// All known tunnel deployment paths (union of all signature paths + common generic names)
var knownTunnelPaths = [
    // reGeorg
    "/tunnel.php", "/tunnel.aspx", "/tunnel.jsp",
    "/reGeorg.php", "/reGeorg.aspx", "/reGeorg.jsp", "/Georg.php",
    // neo-reGeorg
    "/tunnel.ashx", "/neo.php", "/neo.aspx", "/neo.jsp",
    "/forward.php", "/proxy.php",
    // Burrow
    "/burrow", "/tunnel", "/proxy",
    // ABPTTS
    "/abptts.php", "/tunnel.py", "/tunnel.wsgi", "/abptts/server.py",
    // Tunna
    "/conn.php", "/conn.aspx", "/conn.jsp", "/webshell.php",
    // pivotnacci
    "/pivot.php", "/pivot.py", "/pivot", "/shell",
    // Common generic names
    "/http.php", "/socks.php", "/index.ashx",
    "/WebShell.ashx", "/Shell.ashx", "/Proxy.ashx",
    "/test.php", "/cmd.php", "/cmd.aspx", "/cmd.jsp"
];

var scriptExtensions = [".php", ".asp", ".aspx", ".jsp", ".ashx", ".cfm", ".pl", ".py", ".rb", ".cgi", ".shtml", ".phtml"];

// ========== SIGNATURE MATCHING ==========

function matchTunnelSignature(body, respHeaders, path) {
    var bodyTrimmed = (body || "").trim().toLowerCase();
    var bodyLen = bodyTrimmed.length;
    var results = [];

    for (var i = 0; i < tunnelSignatures.length; i++) {
        var sig = tunnelSignatures[i];
        var matched = false;
        var evidence = [];
        var confidence = sig.confidence;
        var severity = sig.severity;

        // Exact body match
        for (var e = 0; e < sig.exactBodies.length; e++) {
            if (bodyTrimmed === sig.exactBodies[e]) {
                matched = true;
                evidence.push("Exact body match: \"" + sig.exactBodies[e] + "\"");
                break;
            }
        }

        // Body substring match
        if (!matched && sig.bodyContains) {
            for (var c = 0; c < sig.bodyContains.length; c++) {
                if (bodyTrimmed.indexOf(sig.bodyContains[c]) !== -1) {
                    matched = true;
                    evidence.push("Body contains: \"" + sig.bodyContains[c] + "\"");
                    break;
                }
            }
        }

        // Response header match (pivotnacci X-Status)
        if (!matched && sig.responseHeaders && respHeaders) {
            for (var rh = 0; rh < sig.responseHeaders.length; rh++) {
                var hdrVal = getHeader(respHeaders, sig.responseHeaders[rh]);
                if (hdrVal !== null) {
                    // pivotnacci: require header + known path to elevate
                    var pathLower = (path || "").toLowerCase();
                    var pathMatch = false;
                    for (var pp = 0; pp < sig.paths.length; pp++) {
                        if (pathLower === sig.paths[pp]) { pathMatch = true; break; }
                    }
                    if (pathMatch) {
                        matched = true;
                        confidence = "firm";
                        severity = "high";
                        evidence.push("Response header: " + sig.responseHeaders[rh] + " at known tunnel path");
                    } else {
                        // Header alone without path is very tentative
                        matched = true;
                        evidence.push("Response header: " + sig.responseHeaders[rh] + " (no path match)");
                    }
                    break;
                }
            }
        }

        // Burrow: require Content-Type: text/plain + short body to avoid FPs
        if (matched && sig.name === "Burrow") {
            var ct = getHeader(respHeaders, "Content-Type") || "";
            var isPlain = ct.toLowerCase().indexOf("text/plain") !== -1;
            var isShort = bodyLen <= (sig.maxBodyLen || 30);
            var pathLower2 = (path || "").toLowerCase();
            var atKnownPath = false;
            for (var bp = 0; bp < sig.paths.length; bp++) {
                if (pathLower2 === sig.paths[bp]) { atKnownPath = true; break; }
            }
            // Require at least 2 of: text/plain, short body, known path
            var signals = 0;
            if (isPlain) signals++;
            if (isShort) signals++;
            if (atKnownPath) signals++;
            if (signals < 2) {
                // Downgrade to tentative/low
                confidence = "tentative";
                severity = "low";
                evidence.push("Weak match (only " + signals + "/3 Burrow signals)");
            } else {
                evidence.push("Content-Type: text/plain, body " + bodyLen + " bytes");
            }
        }

        // neo-reGeorg: exact bodies like "bad request" and "404 not found" are common;
        // only report at known paths or with short body + status 200
        if (matched && sig.name === "neo-reGeorg") {
            var neoBody = bodyTrimmed;
            if (neoBody === "bad request" || neoBody === "404 not found") {
                var neoPathLower = (path || "").toLowerCase();
                var neoAtKnownPath = false;
                for (var np = 0; np < sig.paths.length; np++) {
                    if (neoPathLower === sig.paths[np]) { neoAtKnownPath = true; break; }
                }
                if (!neoAtKnownPath && bodyLen > 20) {
                    // Generic "bad request" or "404 not found" at unknown path — skip
                    matched = false;
                } else if (!neoAtKnownPath) {
                    confidence = "tentative";
                    severity = "medium";
                    evidence.push("Short body at non-standard path — possible custom deployment");
                }
            }
        }

        if (matched) {
            results.push({
                tool: sig.name,
                severity: severity,
                confidence: confidence,
                evidence: evidence
            });
        }
    }

    return results;
}

// ========== PASSIVE DETECTION ==========

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var body = resp.body || "";
        var issues = [];

        // --- Sub-pass 1: Tunnel fingerprint matching ---
        if (resp.status >= 200 && resp.status < 400) {
            var matches = matchTunnelSignature(body, resp.headers, path);
            for (var m = 0; m < matches.length; m++) {
                var dedupKey = host + ":" + matches[m].tool;
                if (seenHosts[dedupKey]) continue;
                seenHosts[dedupKey] = true;

                issues.push({
                    name: "HTTP Tunnel Detected: " + matches[m].tool + " on " + host,
                    detail: "A deployed " + matches[m].tool + " HTTP tunnel server script was detected at " + url + ".\n\n" +
                        "Evidence: " + matches[m].evidence.join("; ") + "\n\n" +
                        "HTTP tunnel scripts allow attackers to tunnel arbitrary TCP traffic through the web server, " +
                        "bypassing firewalls and network segmentation. This is a strong indicator of compromise.",
                    severity: matches[m].severity,
                    confidence: matches[m].confidence,
                    remediation: "Immediately remove the tunnel script. Investigate the server for further indicators of compromise. " +
                        "Review web server access logs for the tunnel endpoint. Check for unauthorized file uploads.",
                    url: url
                });
                callbacks.printOutput("[Tunnel Detector] " + matches[m].tool + " tunnel detected on " + host + path + " (" + matches[m].evidence.join("; ") + ")");
            }
        }

        // --- Sub-pass 2: Tunnel client headers in proxied requests ---
        if (req.headers) {
            var tunnelClientHeaders = ["X-CMD", "X-KEY", "X-TARGET", "X-PORT"];
            var foundHeaders = [];
            for (var th = 0; th < tunnelClientHeaders.length; th++) {
                if (getHeader(req.headers, tunnelClientHeaders[th]) !== null) {
                    foundHeaders.push(tunnelClientHeaders[th]);
                }
            }
            if (foundHeaders.length >= 2) {
                var clientDedupKey = host + ":tunnel-client";
                if (!seenHosts[clientDedupKey]) {
                    seenHosts[clientDedupKey] = true;
                    issues.push({
                        name: "Active Tunnel Client Traffic: neo-reGeorg/Burrow on " + host,
                        detail: "Proxied request to " + url + " contains HTTP tunnel client headers: " + foundHeaders.join(", ") + ".\n\n" +
                            "This indicates an active HTTP tunnel session is in progress through this endpoint. " +
                            "Traffic is being tunneled through the web server via neo-reGeorg or Burrow protocol.",
                        severity: "high",
                        confidence: "certain",
                        remediation: "Identify the tunnel endpoint and remove the server-side script. " +
                            "Block the tunnel client source. Review for lateral movement.",
                        url: url
                    });
                    callbacks.printOutput("[Tunnel Detector] ACTIVE TUNNEL CLIENT detected — headers " + foundHeaders.join(", ") + " in request to " + url);
                }
            }
        }

        // --- Sub-pass 3: Upload form detection ---
        var contentType = getHeader(resp.headers, "Content-Type") || "";
        if (contentType.toLowerCase().indexOf("text/html") !== -1 && body.length > 0) {
            if (!seenUploadForms[url]) {
                // Find <input type="file"> tags
                var inputRegex = /<input[^>]+type\s*=\s*["']?file["']?[^>]*>/gi;
                var inputMatch = inputRegex.exec(body);
                while (inputMatch) {
                    var inputTag = inputMatch[0].toLowerCase();
                    // Check accept attribute for script extensions
                    var acceptMatch = /accept\s*=\s*["']([^"']+)["']/i.exec(inputTag);
                    var acceptsScripts = false;
                    var matchedExt = "";
                    if (acceptMatch) {
                        var acceptVal = acceptMatch[1].toLowerCase();
                        for (var se = 0; se < scriptExtensions.length; se++) {
                            if (acceptVal.indexOf(scriptExtensions[se]) !== -1) {
                                acceptsScripts = true;
                                matchedExt = scriptExtensions[se];
                                break;
                            }
                        }
                    }
                    // Also check if form has no accept restriction (accepts anything)
                    if (!acceptMatch) {
                        // Check nearby form for multipart/form-data and suspicious action
                        var formIdx = body.lastIndexOf("<form", inputMatch.index);
                        if (formIdx !== -1) {
                            var formSnippet = body.substring(formIdx, inputMatch.index + inputMatch[0].length).toLowerCase();
                            if (formSnippet.indexOf("multipart/form-data") !== -1) {
                                var actionMatch = /action\s*=\s*["']([^"']+)["']/i.exec(formSnippet);
                                var actionUrl = actionMatch ? actionMatch[1] : "";
                                var actionLower = actionUrl.toLowerCase();
                                if (actionLower.indexOf("upload") !== -1 || actionLower.indexOf("file") !== -1 ||
                                    actionLower.indexOf("import") !== -1 || actionLower.indexOf("plugin") !== -1 ||
                                    actionLower.indexOf("module") !== -1 || actionLower.indexOf("extension") !== -1 ||
                                    actionLower.indexOf("template") !== -1 || actionLower.indexOf("theme") !== -1 ||
                                    actionLower.indexOf("shell") !== -1 || actionLower.indexOf("script") !== -1) {
                                    acceptsScripts = true;
                                    matchedExt = "unrestricted (action: " + actionUrl + ")";
                                }
                            }
                        }
                    }

                    if (acceptsScripts) {
                        seenUploadForms[url] = true;
                        issues.push({
                            name: "Upload Endpoint Accepting Script Files on " + host,
                            detail: "A file upload form at " + url + " accepts script file types: " + matchedExt + ".\n\n" +
                                "This endpoint could potentially be used to upload HTTP tunnel server scripts " +
                                "(neo-reGeorg, reGeorg, Burrow, etc.) if access controls are insufficient.\n\n" +
                                "Input tag: " + inputMatch[0],
                            severity: "medium",
                            confidence: "tentative",
                            remediation: "Restrict file upload to safe types only. Validate file content (not just extension). " +
                                "Store uploaded files outside the web root. Disable script execution in upload directories.",
                            url: url
                        });
                        callbacks.printOutput("[Tunnel Detector] Upload endpoint accepting scripts at " + url + " (" + matchedExt + ")");
                        break;
                    }
                    inputMatch = inputRegex.exec(body);
                }
            }
        }

        // Evict caches
        var hostKeys = Object.keys(seenHosts);
        if (hostKeys.length > 500) {
            var removeCount = hostKeys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenHosts[hostKeys[r]];
            }
        }
        var uploadKeys = Object.keys(seenUploadForms);
        if (uploadKeys.length > 500) {
            var removeUpload = uploadKeys.length - 400;
            for (var ru = 0; ru < removeUpload; ru++) {
                delete seenUploadForms[uploadKeys[ru]];
            }
        }

        return issues;
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

// Action 1: Scan host for known tunnel deployment paths
callbacks.addContextMenuItem("Scan Host for Tunnel Scripts", "scan-tunnels");
callbacks.registerContextMenuHandler("scan-tunnels", function(targetURL, requestData) {
    callbacks.printOutput("\n[Tunnel Detector] === Scanning Host for Tunnel Scripts at " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var baseUrl = getBaseUrl(targetURL);
    var host = getHost(targetURL);
    var findings = [];
    var confirmedTunnels = [];
    var suspiciousPaths = [];

    if (!baseUrl) {
        callbacks.printOutput("[Tunnel Detector] ERROR: Could not determine base URL.");
        return null;
    }

    // Get 404 fingerprint
    var notFoundUrl = baseUrl + "/pry_tunnel_probe_" + Date.now() + ".nonexistent";
    var notFoundResp = helpers.makeHttpRequest("GET", notFoundUrl, originalHeaders, "");
    var notFoundStatus = notFoundResp ? notFoundResp.status : 404;
    var notFoundLen = notFoundResp ? (notFoundResp.body ? notFoundResp.body.length : 0) : 0;
    callbacks.printOutput("[Tunnel Detector] 404 fingerprint: HTTP " + notFoundStatus + " (" + notFoundLen + " bytes)");

    callbacks.printOutput("[Tunnel Detector] Probing " + knownTunnelPaths.length + " known tunnel paths...");

    for (var i = 0; i < knownTunnelPaths.length; i++) {
        var testUrl = baseUrl + knownTunnelPaths[i];
        var resp = helpers.makeHttpRequest("GET", testUrl, originalHeaders, "");
        if (!resp) continue;

        if (resp.status !== 200) continue;

        var respBody = resp.body || "";
        var respLen = respBody.length;

        // Skip if it matches the 404 fingerprint (soft 404)
        if (Math.abs(respLen - notFoundLen) < Math.max(20, notFoundLen * 0.05) && notFoundLen > 0) continue;

        // Check against tunnel signatures
        var sigMatches = matchTunnelSignature(respBody, resp.headers, knownTunnelPaths[i]);
        if (sigMatches.length > 0) {
            for (var sm = 0; sm < sigMatches.length; sm++) {
                callbacks.printOutput("[Tunnel Detector] CONFIRMED: " + sigMatches[sm].tool + " at " + knownTunnelPaths[i] + " (" + sigMatches[sm].evidence.join("; ") + ")");
                confirmedTunnels.push({
                    path: knownTunnelPaths[i],
                    tool: sigMatches[sm].tool,
                    evidence: sigMatches[sm].evidence,
                    severity: sigMatches[sm].severity,
                    confidence: sigMatches[sm].confidence,
                    bodyLen: respLen
                });
            }
        } else if (respLen > 0 && respLen < 200) {
            // Short static response at known tunnel path without signature match
            callbacks.printOutput("[Tunnel Detector] SUSPICIOUS: " + knownTunnelPaths[i] + " => HTTP 200 (" + respLen + " bytes, short static response)");
            suspiciousPaths.push({
                path: knownTunnelPaths[i],
                bodyLen: respLen,
                bodyPreview: respBody.substring(0, 80).replace(/[\r\n]/g, " ")
            });
        }
    }

    // Report confirmed tunnels
    if (confirmedTunnels.length > 0) {
        var tunnelDetails = [];
        for (var ct = 0; ct < confirmedTunnels.length; ct++) {
            tunnelDetails.push("  " + confirmedTunnels[ct].path + " — " + confirmedTunnels[ct].tool +
                " (" + confirmedTunnels[ct].evidence.join(", ") + ")");
        }

        helpers.reportFinding(
            "HTTP Tunnel Scripts Found: " + confirmedTunnels.length + " Endpoint(s) on " + host,
            "critical",
            "Active scanning discovered " + confirmedTunnels.length + " deployed HTTP tunnel server script(s) on " + host + ":\n\n" +
            tunnelDetails.join("\n") + "\n\n" +
            "HTTP tunnel scripts allow attackers to tunnel arbitrary TCP traffic (SOCKS proxy, reverse shells, " +
            "lateral movement) through the web server, completely bypassing firewall rules and network segmentation.\n\n" +
            "This is a strong indicator of compromise. The attacker likely has or had code execution on this server.",
            targetURL
        );
    }

    // Report suspicious paths
    if (suspiciousPaths.length > 0) {
        var suspDetails = [];
        for (var sp = 0; sp < suspiciousPaths.length; sp++) {
            suspDetails.push("  " + suspiciousPaths[sp].path + " — " + suspiciousPaths[sp].bodyLen +
                " bytes: \"" + suspiciousPaths[sp].bodyPreview + "\"");
        }

        helpers.reportFinding(
            "Suspicious Short Responses at Known Tunnel Paths on " + host,
            "low",
            "The following known tunnel deployment paths returned short static responses (HTTP 200, <200 bytes) " +
            "but did not match a known tunnel signature. These may be custom or modified tunnel scripts:\n\n" +
            suspDetails.join("\n") + "\n\n" +
            "Manual review recommended — use 'Verify Live Tunnel Endpoint' on each path.",
            targetURL
        );
    }

    var totalFound = confirmedTunnels.length + suspiciousPaths.length;
    if (totalFound > 0) {
        callbacks.printOutput("[Tunnel Detector] RESULTS: " + confirmedTunnels.length + " confirmed tunnel(s), " + suspiciousPaths.length + " suspicious path(s).");
    } else {
        callbacks.printOutput("[Tunnel Detector] No tunnel scripts found on " + host + ".");
    }

    callbacks.printOutput("[Tunnel Detector] === Tunnel scan complete ===\n");
    return (confirmedTunnels.length > 0 || suspiciousPaths.length > 0) ? findings : null;
});

// Action 2: Verify a specific URL as a live tunnel endpoint
callbacks.addContextMenuItem("Verify Live Tunnel Endpoint", "verify-tunnel");
callbacks.registerContextMenuHandler("verify-tunnel", function(targetURL, requestData) {
    callbacks.printOutput("\n[Tunnel Detector] === Verifying Tunnel Endpoint: " + targetURL + " ===");

    var originalHeaders = (requestData && requestData.headers) ? requestData.headers : {};
    var host = getHost(targetURL);
    var confirmed = [];

    // Probe 1: reGeorg alive check
    callbacks.printOutput("[Tunnel Detector] Probe 1/5: reGeorg alive check (GET)...");
    var regeorgUrl = targetURL + (targetURL.indexOf("?") === -1 ? "?" : "&") + "cmd=connect&target=127.0.0.1&port=80";
    var regeorgResp = helpers.makeHttpRequest("GET", regeorgUrl, originalHeaders, "");
    if (regeorgResp && regeorgResp.status === 200) {
        var regeorgBody = (regeorgResp.body || "").trim().toLowerCase();
        if (regeorgBody.indexOf("georg says") !== -1) {
            callbacks.printOutput("[Tunnel Detector] CONFIRMED: reGeorg tunnel — alive response received");
            confirmed.push({ tool: "reGeorg", evidence: "Alive response: \"Georg says, 'All seems fine'\"", confidence: "certain" });
        }
    }

    // Probe 2: neo-reGeorg connection attempt
    callbacks.printOutput("[Tunnel Detector] Probe 2/5: neo-reGeorg CONNECT probe (POST)...");
    var neoHeaders = {};
    var hKeys = Object.keys(originalHeaders);
    for (var k = 0; k < hKeys.length; k++) {
        neoHeaders[hKeys[k]] = originalHeaders[hKeys[k]];
    }
    neoHeaders["X-CMD"] = "CONNECT";
    neoHeaders["X-TARGET"] = "127.0.0.1";
    neoHeaders["X-PORT"] = "80";
    neoHeaders["X-KEY"] = "0000000000000000";
    var neoResp = helpers.makeHttpRequest("POST", targetURL, neoHeaders, "");
    if (neoResp && neoResp.status === 200) {
        var neoBody = (neoResp.body || "").trim().toLowerCase();
        if (neoBody.indexOf("verify hmac signature fail") !== -1) {
            callbacks.printOutput("[Tunnel Detector] CONFIRMED: neo-reGeorg tunnel — HMAC rejection received (script present, key unknown)");
            confirmed.push({ tool: "neo-reGeorg", evidence: "HMAC rejection: script is deployed and responding to tunnel commands", confidence: "certain" });
        } else if (neoBody === "nginx configuration error" || neoBody === "bad request" || neoBody === "404 not found") {
            callbacks.printOutput("[Tunnel Detector] LIKELY: neo-reGeorg tunnel — characteristic rejection body");
            confirmed.push({ tool: "neo-reGeorg", evidence: "Characteristic rejection body: \"" + neoBody + "\"", confidence: "firm" });
        }
    }

    // Probe 3: Burrow alive check
    callbacks.printOutput("[Tunnel Detector] Probe 3/5: Burrow alive check (GET with X-Token)...");
    var burrowHeaders = {};
    for (var bk = 0; bk < hKeys.length; bk++) {
        burrowHeaders[hKeys[bk]] = originalHeaders[hKeys[bk]];
    }
    burrowHeaders["X-Token"] = "invalid_token_probe";
    var burrowResp = helpers.makeHttpRequest("GET", targetURL, burrowHeaders, "");
    if (burrowResp && burrowResp.status === 200) {
        var burrowBody = (burrowResp.body || "").trim();
        // Check for JSON response with "success" key
        if (burrowBody.indexOf("{") === 0) {
            try {
                var burrowJson = JSON.parse(burrowBody);
                if (typeof burrowJson.success !== "undefined") {
                    callbacks.printOutput("[Tunnel Detector] CONFIRMED: Burrow tunnel — JSON protocol response");
                    confirmed.push({ tool: "Burrow", evidence: "JSON response with success field: " + burrowBody, confidence: "certain" });
                }
            } catch(e) {
                // not valid JSON, continue
            }
        }
        if (burrowBody.toLowerCase() === "nothing to see here") {
            var burrowCt = getHeader(burrowResp.headers, "Content-Type") || "";
            if (burrowCt.toLowerCase().indexOf("text/plain") !== -1) {
                callbacks.printOutput("[Tunnel Detector] LIKELY: Burrow tunnel — characteristic alive response");
                confirmed.push({ tool: "Burrow", evidence: "Alive response: \"Nothing to see here\" (text/plain)", confidence: "firm" });
            }
        }
    }

    // Probe 4: Tunna connection attempt
    callbacks.printOutput("[Tunnel Detector] Probe 4/5: Tunna probe (POST with X-Addr/X-Port)...");
    var tunnaHeaders = {};
    for (var tk = 0; tk < hKeys.length; tk++) {
        tunnaHeaders[hKeys[tk]] = originalHeaders[hKeys[tk]];
    }
    tunnaHeaders["X-Addr"] = "127.0.0.1";
    tunnaHeaders["X-Port"] = "80";
    var tunnaResp = helpers.makeHttpRequest("POST", targetURL, tunnaHeaders, "");
    if (tunnaResp && tunnaResp.status === 200) {
        var tunnaBody = (tunnaResp.body || "").trim().toLowerCase();
        if (tunnaBody.indexOf("tunna") !== -1 || tunnaBody === "nothing here" || tunnaBody.indexOf("no target configured") !== -1) {
            callbacks.printOutput("[Tunnel Detector] CONFIRMED: Tunna tunnel — characteristic response");
            confirmed.push({ tool: "Tunna", evidence: "Response body: \"" + tunnaBody.substring(0, 80) + "\"", confidence: "firm" });
        }
    }

    // Probe 5: ABPTTS check
    callbacks.printOutput("[Tunnel Detector] Probe 5/5: ABPTTS alive check (GET)...");
    var abpttsResp = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
    if (abpttsResp && abpttsResp.status === 200) {
        var abpttsBody = (abpttsResp.body || "").trim().toLowerCase();
        if (abpttsBody.indexOf("abptts") !== -1) {
            callbacks.printOutput("[Tunnel Detector] CONFIRMED: ABPTTS tunnel — alive response");
            confirmed.push({ tool: "ABPTTS", evidence: "Body contains ABPTTS identifier", confidence: "firm" });
        }
    }

    // Report results
    if (confirmed.length > 0) {
        var details = [];
        for (var cf = 0; cf < confirmed.length; cf++) {
            details.push("  " + confirmed[cf].tool + " (confidence: " + confirmed[cf].confidence + ")\n    " + confirmed[cf].evidence);
        }

        helpers.reportFinding(
            "Live HTTP Tunnel Confirmed at " + targetURL,
            "critical",
            "Verification probes confirmed " + confirmed.length + " active HTTP tunnel protocol(s) at " + targetURL + ":\n\n" +
            details.join("\n\n") + "\n\n" +
            "This endpoint is responding to tunnel protocol commands. An attacker can use this to:\n" +
            "  - Tunnel SOCKS proxy traffic through the web server\n" +
            "  - Bypass firewall rules and network segmentation\n" +
            "  - Establish reverse connections from the internal network\n" +
            "  - Pivot to internal hosts not otherwise reachable\n\n" +
            "This is a confirmed indicator of compromise.",
            targetURL
        );

        callbacks.printOutput("[Tunnel Detector] RESULTS: " + confirmed.length + " tunnel protocol(s) confirmed at " + targetURL);
    } else {
        // Also check baseline GET for any tunnel signature
        var baseResp = helpers.makeHttpRequest("GET", targetURL, originalHeaders, "");
        if (baseResp && baseResp.status === 200) {
            var path = getPath(targetURL);
            var baseMatches = matchTunnelSignature(baseResp.body, baseResp.headers, path);
            if (baseMatches.length > 0) {
                for (var bm = 0; bm < baseMatches.length; bm++) {
                    callbacks.printOutput("[Tunnel Detector] Passive signature match: " + baseMatches[bm].tool + " (" + baseMatches[bm].evidence.join("; ") + ")");
                }
                helpers.reportFinding(
                    "Possible HTTP Tunnel at " + targetURL,
                    baseMatches[0].severity,
                    "Passive signature matching found indicators of " + baseMatches[0].tool + " at " + targetURL + ".\n\n" +
                    "Evidence: " + baseMatches[0].evidence.join("; ") + "\n\n" +
                    "The endpoint did not respond to active tunnel protocol probes, but the response matches known tunnel signatures. " +
                    "This could indicate a modified or custom-configured tunnel script.",
                    targetURL
                );
            } else {
                callbacks.printOutput("[Tunnel Detector] No tunnel protocols detected at this endpoint.");
            }
        } else {
            callbacks.printOutput("[Tunnel Detector] No tunnel protocols detected at this endpoint.");
        }
    }

    callbacks.printOutput("[Tunnel Detector] === Verification complete ===\n");
    return null;
});

callbacks.printOutput("[Tunnel Detector] Extension loaded — detecting " + tunnelSignatures.length + " tunnel tools (passive + active, " + knownTunnelPaths.length + " known paths)");
