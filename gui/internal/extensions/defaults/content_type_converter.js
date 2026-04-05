// Content Type Converter — Active content type conversion testing
// Passive: Detects request content types and logs conversion opportunities.
// Active: Re-sends requests with different Content-Type headers and converted bodies.

registerExtenderCallbacks({
    extensionName: "Content Type Converter",
    extensionDescription: "Detects content types and actively tests if servers accept alternative formats (JSON, XML, form-encoded)",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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

function setContentType(headers, newCT) {
    var result = {};
    var keys = Object.keys(headers);
    for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === "content-type") {
            result[keys[i]] = newCT;
        } else {
            result[keys[i]] = headers[keys[i]];
        }
    }
    return result;
}

function isJsonBody(body) {
    if (!body) return false;
    var trimmed = body.trim();
    return (trimmed.charAt(0) === "{" || trimmed.charAt(0) === "[");
}

function isXmlBody(body) {
    if (!body) return false;
    var trimmed = body.trim();
    return trimmed.indexOf("<?xml") === 0 || (trimmed.charAt(0) === "<" && trimmed.indexOf("</") !== -1);
}

function isFormBody(body) {
    if (!body) return false;
    return body.indexOf("=") !== -1 && body.indexOf("&") !== -1;
}

// Convert form-encoded to JSON
function formToJson(formBody) {
    var obj = {};
    var pairs = formBody.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx !== -1) {
            var key = pairs[i].substring(0, eqIdx);
            var value = pairs[i].substring(eqIdx + 1);
            try { key = helpers.urlDecode(key); } catch (e) {}
            try { value = helpers.urlDecode(value); } catch (e) {}
            obj[key] = value;
        }
    }
    return JSON.stringify(obj);
}

// Convert JSON to form-encoded
function jsonToForm(jsonBody) {
    try {
        var obj = JSON.parse(jsonBody);
        var parts = [];
        var keys = Object.keys(obj);
        for (var i = 0; i < keys.length; i++) {
            parts.push(helpers.urlEncode(keys[i]) + "=" + helpers.urlEncode(String(obj[keys[i]])));
        }
        return parts.join("&");
    } catch (e) {
        return null;
    }
}

// Convert JSON to simple XML
function jsonToXml(jsonBody) {
    try {
        var obj = JSON.parse(jsonBody);
        var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root>\n";
        var keys = Object.keys(obj);
        for (var i = 0; i < keys.length; i++) {
            xml += "  <" + keys[i] + ">" + String(obj[keys[i]]).replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</" + keys[i] + ">\n";
        }
        xml += "</root>";
        return xml;
    } catch (e) {
        return null;
    }
}

// Convert form-encoded to XML
function formToXml(formBody) {
    var jsonStr = formToJson(formBody);
    return jsonToXml(jsonStr);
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
            callbacks.printOutput("[Content Type Converter] " + detectedType + " body at " + req.method + " " + url + " — alternatives: " + alternatives.join(", "));
        }
    },

    responseReceived: function(req, resp) {
        // No response processing needed
    }
});

// ========== ACTIVE CONTEXT MENU HANDLERS ==========

callbacks.addContextMenuItem("Convert Content-Type", "scan");
callbacks.registerContextMenuHandler("scan", function(targetURL, requestData) {
    callbacks.printOutput("\n[Content Type Converter] === Testing Content-Type Conversions on " + targetURL + " ===");

    var method = (requestData && requestData.method) ? requestData.method : "POST";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";
    var contentType = getContentType(headers);

    if (!body) {
        callbacks.printOutput("[Content Type Converter] Result: No request body to convert. Use on a POST/PUT/PATCH request.");
        return null;
    }

    // Send baseline
    callbacks.printOutput("[Content Type Converter] Sending baseline " + method + " with original content type...");
    var baseline = helpers.makeHttpRequest(method, targetURL, headers, body);
    if (!baseline || !baseline.status) {
        callbacks.printOutput("[Content Type Converter] Result: Could not reach target.");
        return null;
    }
    var baselineLen = baseline.body ? baseline.body.length : 0;
    callbacks.printOutput("[Content Type Converter] Baseline: HTTP " + baseline.status + " (" + baselineLen + " bytes)");

    var conversions = [];
    var detectedType = "";

    // Determine source type and generate conversions
    if (contentType.indexOf("json") !== -1 || isJsonBody(body)) {
        detectedType = "JSON";
        var formBody = jsonToForm(body);
        if (formBody) {
            conversions.push({ name: "JSON -> Form-encoded", ct: "application/x-www-form-urlencoded", body: formBody });
        }
        var xmlBody = jsonToXml(body);
        if (xmlBody) {
            conversions.push({ name: "JSON -> XML", ct: "application/xml", body: xmlBody });
            conversions.push({ name: "JSON -> XML (text/xml)", ct: "text/xml", body: xmlBody });
        }
    } else if (contentType.indexOf("x-www-form-urlencoded") !== -1 || isFormBody(body)) {
        detectedType = "Form-encoded";
        var jsonBody = formToJson(body);
        conversions.push({ name: "Form -> JSON", ct: "application/json", body: jsonBody });
        var xmlBody2 = formToXml(body);
        if (xmlBody2) {
            conversions.push({ name: "Form -> XML", ct: "application/xml", body: xmlBody2 });
        }
    } else if (contentType.indexOf("xml") !== -1 || isXmlBody(body)) {
        detectedType = "XML";
        // Try sending the XML body as JSON (server may auto-parse)
        conversions.push({ name: "XML -> JSON (same body)", ct: "application/json", body: body });
        conversions.push({ name: "XML -> Form (same body)", ct: "application/x-www-form-urlencoded", body: body });
    }

    // Also try with no content-type
    conversions.push({ name: "No Content-Type header", ct: "", body: body });

    callbacks.printOutput("[Content Type Converter] Detected source type: " + (detectedType || "unknown"));
    var findings = 0;

    for (var i = 0; i < conversions.length; i++) {
        var conv = conversions[i];
        callbacks.printOutput("[Content Type Converter] Testing: " + conv.name);

        var testHeaders;
        if (conv.ct) {
            testHeaders = setContentType(headers, conv.ct);
        } else {
            // Remove Content-Type entirely
            testHeaders = {};
            var hKeys = Object.keys(headers);
            for (var hk = 0; hk < hKeys.length; hk++) {
                if (hKeys[hk].toLowerCase() !== "content-type") {
                    testHeaders[hKeys[hk]] = headers[hKeys[hk]];
                }
            }
        }

        var resp = helpers.makeHttpRequest(method, targetURL, testHeaders, conv.body);
        if (!resp || !resp.status) {
            callbacks.printOutput("[Content Type Converter]   No response");
            continue;
        }

        var respLen = resp.body ? resp.body.length : 0;
        var accepted = resp.status >= 200 && resp.status < 400;

        callbacks.printOutput("[Content Type Converter]   HTTP " + resp.status + " (" + respLen + " bytes)" + (accepted ? " — ACCEPTED" : ""));

        if (accepted && resp.status === baseline.status) {
            callbacks.printOutput("[Content Type Converter] FINDING: Server accepted alternative content type: " + conv.name);
            helpers.reportFinding(
                "Content-Type Accepted: " + conv.name,
                "info",
                "The endpoint " + method + " " + targetURL + " accepted a request with converted content type (" +
                conv.name + "). Original returned HTTP " + baseline.status + " (" + baselineLen + " bytes), " +
                "converted returned HTTP " + resp.status + " (" + respLen + " bytes). " +
                "Different content types may bypass input validation or WAF rules.",
                targetURL
            );
            findings++;
        }
    }

    if (findings === 0) {
        callbacks.printOutput("[Content Type Converter] Result: Server only accepted original content type.");
    } else {
        callbacks.printOutput("[Content Type Converter] Result: " + findings + " alternative content type(s) accepted.");
    }
    callbacks.printOutput("[Content Type Converter] === Content-type conversion test complete ===\n");
    return null;
});

callbacks.printOutput("[Content Type Converter] Extension loaded — monitoring request content types for conversion opportunities");
