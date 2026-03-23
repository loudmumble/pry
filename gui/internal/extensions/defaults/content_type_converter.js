// Content Type Converter — Passive content type conversion detector
// Detects request content types and logs when alternative formats could be tested.

registerExtenderCallbacks({
    extensionName: "Content Type Converter",
    extensionDescription: "Detects request content types and identifies conversion opportunities for security testing",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenUrls = {};

function getContentType(headers) {
    if (!headers) return "";
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            return headers[keys[i]].toLowerCase();
        }
    }
    return "";
}

function isJsonBody(body) {
    if (!body) return false;
    var trimmed = body.trim();
    return (trimmed.charAt(0) === "{" || trimmed.charAt(0) === "[");
}

function isXmlBody(body) {
    if (!body) return false;
    var trimmed = body.trim();
    return trimmed.indexOf("<?xml") === 0 || trimmed.indexOf("<") === 0;
}

function isFormBody(body) {
    if (!body) return false;
    return body.indexOf("=") !== -1 && body.indexOf("&") !== -1;
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url || !req.body) return;
        if (!req.method || req.method === "GET" || req.method === "HEAD") return;

        var url = req.url;
        var contentType = getContentType(req.headers);
        var body = req.body;

        if (!contentType && !body) return;

        var urlKey = req.method + " " + url;
        if (seenUrls[urlKey]) return;
        seenUrls[urlKey] = true;

        var detectedType = "";
        var alternatives = [];

        if (contentType.indexOf("application/json") !== -1 || isJsonBody(body)) {
            detectedType = "JSON";
            alternatives.push("XML (application/xml)");
            alternatives.push("Form-encoded (application/x-www-form-urlencoded)");
        } else if (contentType.indexOf("application/xml") !== -1 || contentType.indexOf("text/xml") !== -1 || isXmlBody(body)) {
            detectedType = "XML";
            alternatives.push("JSON (application/json)");
            alternatives.push("Form-encoded (application/x-www-form-urlencoded)");
        } else if (contentType.indexOf("application/x-www-form-urlencoded") !== -1 || isFormBody(body)) {
            detectedType = "Form-encoded";
            alternatives.push("JSON (application/json)");
            alternatives.push("XML (application/xml)");
        } else if (contentType.indexOf("multipart/form-data") !== -1) {
            detectedType = "Multipart Form";
            alternatives.push("JSON (application/json)");
            alternatives.push("Form-encoded (application/x-www-form-urlencoded)");
        }

        if (detectedType && alternatives.length > 0) {
            var altStr = alternatives.join(", ");
            callbacks.printOutput("[Content Type Converter] " + detectedType + " body detected at " + req.method + " " + url + " — alternatives: " + altStr);
        }
    },

    responseReceived: function(req, resp) {
        // No response processing needed for this extension
    }
});

callbacks.addContextMenuItem("Convert Content-Type", "scan");
callbacks.addContextMenuItem("Test JSON → XML Conversion", "test-json-xml");
callbacks.printOutput("[Content Type Converter] Extension loaded — monitoring request content types for conversion opportunities");
