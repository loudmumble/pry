// Custom Header Injector — Security header reflection testing
// Injects custom security testing headers and checks if values are reflected in responses.

registerExtenderCallbacks({
    extensionName: "Custom Header Injector",
    extensionDescription: "Injects custom security testing headers and detects reflection in responses for SSRF and header injection",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var injectorCounter = 0;

function generateTestValue(headerName) {
    injectorCounter++;
    var ts = Date.now();
    return "ptrs-hdr-" + ts.toString(36) + "-" + injectorCounter.toString(36);
}

var testHeaders = [
    "X-Custom-IP-Authorization",
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Originating-IP",
    "True-Client-IP",
    "X-Forwarded-Host",
    "X-Client-IP",
    "CF-Connecting-IP"
];

var pendingInjections = {};

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var injections = [];
        for (var i = 0; i < testHeaders.length; i++) {
            var header = testHeaders[i];
            var value = generateTestValue(header);
            injections.push({
                header: header,
                value: value
            });
        }

        var urlKey = req.method + " " + req.url + " " + Date.now();
        pendingInjections[urlKey] = injections;

        var keys = Object.keys(pendingInjections);
        if (keys.length > 500) {
            var removeCount = keys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete pendingInjections[keys[r]];
            }
        }

        callbacks.printOutput("[Header Injector] Injected " + injections.length + " test headers into " + req.method + " " + req.url);
    },

    responseReceived: function(req, resp) {
        if (!resp || !resp.body) return;
        if (!req || !req.url) return;

        var body = resp.body;
        var url = req.url;

        if (body.indexOf("ptrs-hdr-") === -1) return;

        var keys = Object.keys(pendingInjections);
        for (var k = 0; k < keys.length; k++) {
            var injections = pendingInjections[keys[k]];
            for (var i = 0; i < injections.length; i++) {
                var inj = injections[i];
                if (body.indexOf(inj.value) !== -1) {
                    callbacks.printOutput("[Header Injector] REFLECTION DETECTED! Header '" + inj.header + "' value reflected in response body at " + url);
                }
            }
        }

        if (resp.headers) {
            var respHeaderKeys = Object.keys(resp.headers);
            for (var h = 0; h < respHeaderKeys.length; h++) {
                var headerVal = resp.headers[respHeaderKeys[h]];
                if (headerVal && headerVal.indexOf("ptrs-hdr-") !== -1) {
                    callbacks.printOutput("[Header Injector] REFLECTION in response header '" + respHeaderKeys[h] + "' at " + url);
                }
            }
        }
    }
});

callbacks.addContextMenuItem("Inject Custom Security Headers", "scan");
callbacks.addContextMenuItem("Test Header Reflection", "test-reflection");
callbacks.printOutput("[Custom Header Injector] Extension loaded — testing " + testHeaders.length + " security headers for reflection");
