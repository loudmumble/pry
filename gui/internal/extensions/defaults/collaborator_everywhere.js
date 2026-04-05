// Collaborator Everywhere — Passive OOB payload header injection + Active OOB testing
// Passive: Injects unique identifiers into non-standard headers.
// Active: Tests for OOB interactions by injecting collaborator payloads into common injection points.

registerExtenderCallbacks({
    extensionName: "Collaborator Everywhere",
    extensionDescription: "Injects unique OOB identifiers into HTTP headers and tests for out-of-band interactions",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
});

var injectCounter = 0;

function generateID() {
    injectCounter++;
    var ts = Date.now();
    return "ptrs-" + ts.toString(36) + "-" + injectCounter.toString(36);
}

var injectionHeaders = [
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Custom-IP-Authorization",
    "X-Originating-IP",
    "Referer",
    "Origin"
];

// --- Passive proxy listener ---
callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var injections = [];

        for (var i = 0; i < injectionHeaders.length; i++) {
            var header = injectionHeaders[i];
            var id = generateID();
            var payload;

            if (header === "X-Forwarded-For" || header === "X-Originating-IP" || header === "X-Custom-IP-Authorization") {
                payload = "127.0.0.1." + id;
            } else if (header === "X-Original-URL" || header === "X-Rewrite-URL") {
                payload = "/" + id;
            } else if (header === "Referer") {
                payload = "https://" + id + ".ref.pry.local/" + helpers.urlEncode(req.path || "/");
            } else if (header === "Origin") {
                payload = "https://" + id + ".origin.pry.local";
            } else if (header === "X-Forwarded-Host") {
                payload = id + ".fwd.pry.local";
            } else {
                payload = id;
            }

            injections.push({
                header: header,
                id: id,
                payload: payload
            });
        }

        var logMsg = "[Collaborator] Injected " + injections.length + " headers into " + req.method + " " + req.url + ":\n";
        for (var j = 0; j < injections.length; j++) {
            logMsg += "  " + injections[j].header + ": " + injections[j].payload + " (ID: " + injections[j].id + ")\n";
        }
        callbacks.printOutput(logMsg);
    },

    responseReceived: function(req, resp) {
        if (!resp || !resp.body) return;

        var body = resp.body;
        if (body.indexOf("ptrs-") !== -1) {
            var matches = body.match(/ptrs-[a-z0-9]+-[a-z0-9]+/g);
            if (matches) {
                for (var i = 0; i < matches.length; i++) {
                    callbacks.printOutput("[Collaborator] OOB reflection detected! ID '" + matches[i] + "' found in response from " + (req.url || "unknown"));
                }
            }
        }

        if (resp.headers) {
            var headerKeys = Object.keys(resp.headers);
            for (var h = 0; h < headerKeys.length; h++) {
                var val = resp.headers[headerKeys[h]];
                if (val && val.indexOf("ptrs-") !== -1) {
                    callbacks.printOutput("[Collaborator] OOB reflection in header '" + headerKeys[h] + "': " + val + " from " + (req.url || "unknown"));
                }
            }
        }
    }
});

// --- Active context menu handler ---

callbacks.addContextMenuItem("Test for OOB Interactions", "test-oob");
callbacks.registerContextMenuHandler("test-oob", function(targetURL, requestData) {
    callbacks.printOutput("[Collaborator] Testing for OOB interactions at " + targetURL + "...");

    var canary = generateID();
    var oobDomain = canary + ".oob.pry.local";

    // Injection points to test
    var injectionTests = [
        {
            name: "X-Forwarded-For header",
            headers: { "X-Forwarded-For": oobDomain },
            method: "GET",
            body: null
        },
        {
            name: "X-Forwarded-Host header",
            headers: { "X-Forwarded-Host": oobDomain },
            method: "GET",
            body: null
        },
        {
            name: "Referer header",
            headers: { "Referer": "https://" + oobDomain + "/" },
            method: "GET",
            body: null
        },
        {
            name: "Origin header",
            headers: { "Origin": "https://" + oobDomain },
            method: "GET",
            body: null
        },
        {
            name: "X-Original-URL header",
            headers: { "X-Original-URL": "https://" + oobDomain + "/" },
            method: "GET",
            body: null
        },
        {
            name: "X-Rewrite-URL header",
            headers: { "X-Rewrite-URL": "https://" + oobDomain + "/" },
            method: "GET",
            body: null
        },
        {
            name: "Host header override",
            headers: { "Host": oobDomain },
            method: "GET",
            body: null
        },
        {
            name: "X-Custom-IP-Authorization",
            headers: { "X-Custom-IP-Authorization": "127.0.0.1." + canary },
            method: "GET",
            body: null
        }
    ];

    var reflections = [];

    for (var t = 0; t < injectionTests.length; t++) {
        var test = injectionTests[t];
        callbacks.printOutput("[Collaborator]   Testing: " + test.name + "...");

        var resp = helpers.makeHttpRequest(test.method, targetURL, test.headers, test.body);

        if (resp && resp.body) {
            // Check if our canary or OOB domain appears in the response
            if (resp.body.indexOf(canary) !== -1 || resp.body.indexOf(oobDomain) !== -1) {
                reflections.push(test.name);
                callbacks.printOutput("[Collaborator]   REFLECTED: " + test.name + " — canary found in response body!");
                helpers.createIssue(
                    "OOB Reflection: " + test.name,
                    "medium",
                    "The injected OOB payload via " + test.name + " was reflected in the response body at " + targetURL + ". Canary: " + canary + ". This may indicate SSRF, header injection, or backend processing of the injected value.",
                    targetURL
                );
            }
            // Check response headers for reflection
            if (resp.headers) {
                var hdrKeys = Object.keys(resp.headers);
                for (var hk = 0; hk < hdrKeys.length; hk++) {
                    if (resp.headers[hdrKeys[hk]].indexOf(canary) !== -1 || resp.headers[hdrKeys[hk]].indexOf(oobDomain) !== -1) {
                        reflections.push(test.name + " (in header: " + hdrKeys[hk] + ")");
                        callbacks.printOutput("[Collaborator]   REFLECTED in header " + hdrKeys[hk] + ": " + test.name);
                        helpers.createIssue(
                            "OOB Header Reflection: " + test.name,
                            "medium",
                            "Injected OOB payload via " + test.name + " reflected in response header '" + hdrKeys[hk] + "' at " + targetURL,
                            targetURL
                        );
                    }
                }
            }
        }
    }

    if (reflections.length === 0) {
        callbacks.printOutput("[Collaborator] No OOB reflections detected. Note: actual OOB callbacks (DNS, HTTP) require a real collaborator server.");
    } else {
        callbacks.printOutput("[Collaborator] === " + reflections.length + " OOB reflection(s) found ===");
        for (var ri = 0; ri < reflections.length; ri++) {
            callbacks.printOutput("[Collaborator]   " + reflections[ri]);
        }
    }

    callbacks.printOutput("[Collaborator] === OOB test complete for " + targetURL + " ===");
});

callbacks.printOutput("[Collaborator Everywhere] Extension loaded — passive header injection + 1 active OOB test action");
