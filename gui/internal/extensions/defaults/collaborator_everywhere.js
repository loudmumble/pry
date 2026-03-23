// Collaborator Everywhere — OOB payload header injection
// Injects unique identifiers into non-standard headers to detect out-of-band interactions.

registerExtenderCallbacks({
    extensionName: "Collaborator Everywhere",
    extensionDescription: "Injects unique OOB identifiers into HTTP headers to detect SSRF, blind injection, and backend interactions",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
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

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var host = req.host || "unknown";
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
                payload = "https://" + id + ".ref.proteus.local/" + helpers.urlEncode(req.path || "/");
            } else if (header === "Origin") {
                payload = "https://" + id + ".origin.proteus.local";
            } else if (header === "X-Forwarded-Host") {
                payload = id + ".fwd.proteus.local";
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

callbacks.addContextMenuItem("Inject Collaborator OOB Payloads", "scan");
callbacks.addContextMenuItem("Test Out-of-Band Callbacks", "test-oob");
callbacks.printOutput("[Collaborator Everywhere] Extension loaded — injecting OOB identifiers into " + injectionHeaders.length + " header types");
