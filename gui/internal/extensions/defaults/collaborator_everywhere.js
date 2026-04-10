// Collaborator Everywhere — Real OOB payload injection via request modification
// Passive: Injects real Interactsh OOB payloads into non-standard headers for
// every proxied request, then monitors responses for reflections.
// Active: Tests specific OOB injection points and polls for interactions.

registerExtenderCallbacks({
    extensionName: "Collaborator Everywhere",
    extensionDescription: "Injects real Interactsh OOB payloads into HTTP headers and polls for out-of-band interactions",
    extensionVersion: "3.0.0",
    extensionAuthor: "Pry"
});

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

// Track injected payloads for correlation (subdomain -> header name + URL)
var injectedPayloads = {};
var injectionCount = 0;

// === PASSIVE: Inject OOB payloads into every proxied request ===

callbacks.registerRequestModifier(function(req) {
    // Generate a unique OOB payload for each header injection
    var modified = false;
    var headers = req.headers || {};

    for (var i = 0; i < injectionHeaders.length; i++) {
        var header = injectionHeaders[i];
        // Skip headers that are already set by the original request
        if (headers[header]) continue;

        var payload = helpers.generateCollaboratorPayload("dns");
        if (!payload || payload === "") continue;

        if (header === "X-Forwarded-For" || header === "X-Originating-IP" || header === "X-Custom-IP-Authorization") {
            headers[header] = "127.0.0.1, " + payload;
        } else if (header === "X-Original-URL" || header === "X-Rewrite-URL") {
            headers[header] = "/" + payload;
        } else if (header === "Referer") {
            headers[header] = "https://" + payload + "/";
        } else if (header === "Origin") {
            headers[header] = "https://" + payload;
        } else if (header === "X-Forwarded-Host") {
            headers[header] = payload;
        } else {
            headers[header] = payload;
        }

        // Track the injection for later correlation
        injectedPayloads[payload] = { header: header, injectionIndex: injectionCount };
        modified = true;
    }

    if (modified) {
        injectionCount++;
        // Evict old tracking entries
        var keys = Object.keys(injectedPayloads);
        if (keys.length > 5000) {
            var removeCount = keys.length - 4000;
            for (var r = 0; r < removeCount; r++) {
                delete injectedPayloads[keys[r]];
            }
        }
    }

    return { headers: headers, body: req.body };
});

// === PASSIVE: Monitor responses for OOB payload reflections ===

callbacks.addProxyListener({
    requestReceived: function() {},

    responseReceived: function(req, resp) {
        if (!resp || !resp.body) return;
        if (!req || !req.url) return;

        var body = resp.body;
        var payloadKeys = Object.keys(injectedPayloads);

        for (var i = 0; i < payloadKeys.length; i++) {
            var payload = payloadKeys[i];
            if (body.indexOf(payload) !== -1) {
                var info = injectedPayloads[payload];
                callbacks.printOutput("[Collaborator] OOB payload REFLECTED in response from " + req.url + " via header: " + info.header);
                helpers.reportFinding(
                    "OOB Payload Reflection via " + info.header,
                    "medium",
                    "An Interactsh OOB payload injected via the '" + info.header + "' header was reflected in the response body at " + req.url + ". " +
                    "This indicates the server processes and reflects this header, which may enable SSRF, cache poisoning, or header injection attacks. " +
                    "Payload: " + payload,
                    req.url
                );
            }
        }

        // Check response headers for reflection too
        if (resp.headers) {
            var hdrKeys = Object.keys(resp.headers);
            for (var h = 0; h < hdrKeys.length; h++) {
                var hdrVal = resp.headers[hdrKeys[h]];
                if (!hdrVal) continue;
                for (var p = 0; p < payloadKeys.length; p++) {
                    if (hdrVal.indexOf(payloadKeys[p]) !== -1) {
                        var hdrInfo = injectedPayloads[payloadKeys[p]];
                        callbacks.printOutput("[Collaborator] OOB payload reflected in response header '" + hdrKeys[h] + "' from " + req.url);
                        helpers.reportFinding(
                            "OOB Header Reflection: " + hdrInfo.header + " → " + hdrKeys[h],
                            "medium",
                            "Injected OOB payload via '" + hdrInfo.header + "' reflected in response header '" + hdrKeys[h] + "' at " + req.url,
                            req.url
                        );
                    }
                }
            }
        }
    }
});

// === ACTIVE: Test for OOB interactions on a specific URL ===

callbacks.addContextMenuItem("Test for OOB Interactions", "test-oob");
callbacks.registerContextMenuHandler("test-oob", function(targetURL, requestData) {
    callbacks.printOutput("\n[Collaborator] === Testing OOB Interactions at " + targetURL + " ===");

    var oobPayload = helpers.generateCollaboratorPayload("dns");
    if (!oobPayload || oobPayload === "") {
        callbacks.printOutput("[Collaborator] ERROR: Collaborator not registered. Register via the Collaborator panel first.");
        return null;
    }

    var injectionTests = [
        { name: "X-Forwarded-For", headers: { "X-Forwarded-For": oobPayload } },
        { name: "X-Forwarded-Host", headers: { "X-Forwarded-Host": oobPayload } },
        { name: "Referer", headers: { "Referer": "https://" + oobPayload + "/" } },
        { name: "Origin", headers: { "Origin": "https://" + oobPayload } },
        { name: "X-Original-URL", headers: { "X-Original-URL": "https://" + oobPayload + "/" } },
        { name: "X-Rewrite-URL", headers: { "X-Rewrite-URL": "https://" + oobPayload + "/" } },
        { name: "Host override", headers: { "Host": oobPayload } },
        { name: "X-Custom-IP-Authorization", headers: { "X-Custom-IP-Authorization": "127.0.0.1, " + oobPayload } }
    ];

    var reflections = [];

    for (var t = 0; t < injectionTests.length; t++) {
        var test = injectionTests[t];
        callbacks.printOutput("[Collaborator]   Testing: " + test.name + "...");

        var resp = helpers.makeHttpRequest("GET", targetURL, test.headers, "");
        if (!resp) continue;

        if (resp.body && resp.body.indexOf(oobPayload) !== -1) {
            reflections.push(test.name + " (body)");
            callbacks.printOutput("[Collaborator]   REFLECTED: " + test.name + " — payload found in response body!");
            helpers.reportFinding(
                "OOB Reflection: " + test.name,
                "medium",
                "Injected OOB payload via " + test.name + " was reflected in the response body at " + targetURL +
                ". Payload: " + oobPayload,
                targetURL
            );
        }
        if (resp.headers) {
            var hdrKeys = Object.keys(resp.headers);
            for (var hk = 0; hk < hdrKeys.length; hk++) {
                if (resp.headers[hdrKeys[hk]] && resp.headers[hdrKeys[hk]].indexOf(oobPayload) !== -1) {
                    reflections.push(test.name + " (header: " + hdrKeys[hk] + ")");
                    callbacks.printOutput("[Collaborator]   REFLECTED in header " + hdrKeys[hk]);
                }
            }
        }
    }

    // Poll for actual OOB callbacks
    callbacks.printOutput("[Collaborator] Polling for OOB interactions (DNS/HTTP callbacks)...");
    var interactions = helpers.pollCollaboratorInteractions();
    if (interactions && interactions.length > 0) {
        for (var ix = 0; ix < interactions.length; ix++) {
            var interaction = interactions[ix];
            callbacks.printOutput("[Collaborator]   OOB CALLBACK: " + interaction.protocol + " from " + interaction.remote_address);
            helpers.reportFinding(
                "Out-of-Band Interaction Detected: " + interaction.protocol.toUpperCase(),
                "high",
                "An out-of-band " + interaction.protocol + " interaction was received from " + interaction.remote_address +
                " during testing of " + targetURL + ". This confirms the server made an external request to the injected payload domain. " +
                "Full ID: " + interaction.full_id,
                targetURL
            );
        }
    } else {
        callbacks.printOutput("[Collaborator] No OOB interactions received yet. Callbacks may arrive later — check the Collaborator panel.");
    }

    if (reflections.length === 0 && (!interactions || interactions.length === 0)) {
        callbacks.printOutput("[Collaborator] No reflections or OOB callbacks detected.");
    } else {
        callbacks.printOutput("[Collaborator] === " + reflections.length + " reflection(s), " + (interactions ? interactions.length : 0) + " OOB callback(s) ===");
    }

    callbacks.printOutput("[Collaborator] === OOB test complete for " + targetURL + " ===\n");
    return null;
});

callbacks.printOutput("[Collaborator Everywhere] v3 loaded — real Interactsh OOB injection via request modifier + active testing");
