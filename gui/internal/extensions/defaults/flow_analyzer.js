// Flow Analyzer — Request/response flow pattern tracking
// Detects redirect chains, authentication flows, API call sequences, and request dependencies.

registerExtenderCallbacks({
    extensionName: "Flow Analyzer",
    extensionDescription: "Tracks request/response flow patterns including redirect chains, authentication flows, and API call sequences",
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

var requestHistory = [];
var maxHistory = 200;
var redirectChains = {};
var authFlows = [];

var authPatterns = [
    { pattern: /\/login/i, type: "login" },
    { pattern: /\/signin/i, type: "login" },
    { pattern: /\/auth/i, type: "auth" },
    { pattern: /\/authenticate/i, type: "auth" },
    { pattern: /\/oauth/i, type: "oauth" },
    { pattern: /\/sso/i, type: "sso" },
    { pattern: /\/saml/i, type: "saml" },
    { pattern: /\/callback/i, type: "callback" },
    { pattern: /\/dashboard/i, type: "dashboard" },
    { pattern: /\/home/i, type: "post-auth" },
    { pattern: /\/account/i, type: "post-auth" },
    { pattern: /\/profile/i, type: "post-auth" },
    { pattern: /\/api\/session/i, type: "session" },
    { pattern: /\/api\/token/i, type: "token" },
    { pattern: /\/logout/i, type: "logout" },
    { pattern: /\/register/i, type: "register" },
    { pattern: /\/signup/i, type: "register" },
    { pattern: /\/forgot[-_]?password/i, type: "password-reset" },
    { pattern: /\/reset[-_]?password/i, type: "password-reset" },
    { pattern: /\/verify/i, type: "verification" },
    { pattern: /\/confirm/i, type: "confirmation" },
    { pattern: /\/2fa/i, type: "mfa" },
    { pattern: /\/mfa/i, type: "mfa" },
    { pattern: /\/otp/i, type: "mfa" }
];

var apiPatterns = [
    { pattern: /\/api\/v[0-9]+\//i, type: "versioned-api" },
    { pattern: /\/api\//i, type: "api" },
    { pattern: /\/graphql/i, type: "graphql" },
    { pattern: /\/rest\//i, type: "rest" }
];

function identifyRequestType(path) {
    for (var i = 0; i < authPatterns.length; i++) {
        if (authPatterns[i].pattern.test(path)) {
            return authPatterns[i].type;
        }
    }
    for (var j = 0; j < apiPatterns.length; j++) {
        if (apiPatterns[j].pattern.test(path)) {
            return apiPatterns[j].type;
        }
    }
    return "other";
}

function getHostFromUrl(url) {
    var match = /^https?:\/\/([^\/\?#]+)/.exec(url);
    return match ? match[1] : "unknown";
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        // Track on response for complete data
    },

    responseReceived: function(req, resp) {
        if (!req || !req.url || !resp) return;

        var url = req.url;
        var path = req.path || "";
        var host = req.host || getHostFromUrl(url);
        var now = Date.now();

        var entry = {
            timestamp: now,
            method: req.method || "GET",
            url: url,
            path: path,
            host: host,
            status: resp.status || 0,
            type: identifyRequestType(path)
        };

        // Add to history
        requestHistory.push(entry);
        if (requestHistory.length > maxHistory) {
            requestHistory.shift();
        }

        // Track redirect chains
        if (resp.status >= 300 && resp.status < 400) {
            var location = getHeader(resp.headers, "Location");
            if (location) {
                var chainKey = host + ":" + path;
                if (!redirectChains[chainKey]) {
                    redirectChains[chainKey] = [];
                }
                redirectChains[chainKey].push({
                    from: url,
                    to: location,
                    status: resp.status,
                    timestamp: now
                });

                // Report long redirect chains
                if (redirectChains[chainKey].length >= 3) {
                    var chain = redirectChains[chainKey];
                    var chainStr = "";
                    for (var c = 0; c < chain.length; c++) {
                        chainStr += chain[c].from + " -> [" + chain[c].status + "] -> ";
                    }
                    chainStr += chain[chain.length - 1].to;

                    callbacks.printOutput("[Flow Analyzer] Redirect chain detected (" + chain.length + " hops): " + chainStr);
                    redirectChains[chainKey] = [];
                }
            }
        }

        // Detect authentication flows
        if (entry.type === "login" || entry.type === "auth" || entry.type === "oauth" || entry.type === "sso") {
            // Look at recent history for flow pattern
            var flowWindow = [];
            var cutoff = now - 30000; // 30 second window
            for (var h = requestHistory.length - 1; h >= 0 && h >= requestHistory.length - 20; h--) {
                if (requestHistory[h].timestamp >= cutoff && requestHistory[h].host === host) {
                    flowWindow.unshift(requestHistory[h]);
                }
            }

            if (flowWindow.length >= 2) {
                var flowTypes = [];
                for (var fw = 0; fw < flowWindow.length; fw++) {
                    if (flowWindow[fw].type !== "other") {
                        flowTypes.push(flowWindow[fw].type + "(" + flowWindow[fw].status + ")");
                    }
                }

                if (flowTypes.length >= 2) {
                    callbacks.printOutput("[Flow Analyzer] Authentication flow detected on " + host + ": " + flowTypes.join(" -> "));
                }
            }
        }

        // Detect API call sequences (same host, rapid succession)
        if (entry.type === "api" || entry.type === "versioned-api" || entry.type === "rest") {
            var apiWindow = [];
            var apiCutoff = now - 5000; // 5 second window
            for (var a = requestHistory.length - 1; a >= 0 && a >= requestHistory.length - 10; a--) {
                var hEntry = requestHistory[a];
                if (hEntry.timestamp >= apiCutoff && hEntry.host === host &&
                    (hEntry.type === "api" || hEntry.type === "versioned-api" || hEntry.type === "rest")) {
                    apiWindow.unshift(hEntry);
                }
            }

            if (apiWindow.length >= 3) {
                var apiPaths = [];
                for (var ap = 0; ap < apiWindow.length; ap++) {
                    apiPaths.push(apiWindow[ap].method + " " + apiWindow[ap].path + " [" + apiWindow[ap].status + "]");
                }
                callbacks.printOutput("[Flow Analyzer] API sequence on " + host + ": " + apiPaths.join(" -> "));
            }
        }

        // Detect dependency indicators (Set-Cookie followed by Cookie usage)
        if (resp.status >= 200 && resp.status < 400) {
            var setCookie = getHeader(resp.headers, "Set-Cookie");
            if (setCookie) {
                callbacks.printOutput("[Flow Analyzer] Session token set at " + entry.method + " " + path +
                    " [" + entry.status + "] — subsequent requests may depend on this cookie");
            }
        }
    }
});

callbacks.addContextMenuItem("Analyze Request / Response Flow", "scan");
callbacks.addContextMenuItem("Detect Multi-Step Sequences", "detect-flow");
callbacks.printOutput("[Flow Analyzer] Extension loaded — tracking request/response flow patterns");
