// Hackvertor — Encoding opportunity detection
// Detects base64-encoded values, URL-encoded values, hex-encoded data,
// and suggests encoding chain transformations for testing.

registerExtenderCallbacks({
    extensionName: "Hackvertor",
    extensionDescription: "Detects encoding patterns in requests/responses and suggests encoding chain transformations for testing",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenFindings = {};

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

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

// Check if string looks like base64
function isLikelyBase64(str) {
    if (str.length < 8) return false;
    if (str.length % 4 !== 0 && str.indexOf("=") === -1) {
        // URL-safe base64 may not be padded
        if (!/^[A-Za-z0-9+\/\-_]+={0,2}$/.test(str)) return false;
    } else {
        if (!/^[A-Za-z0-9+\/\-_]+=*$/.test(str)) return false;
    }
    // Must have mixed case or digits to reduce false positives
    if (/^[a-z]+$/i.test(str)) return false;
    return true;
}

// Check if string looks hex-encoded
function isLikelyHex(str) {
    if (str.length < 8 || str.length % 2 !== 0) return false;
    return /^[0-9a-fA-F]+$/.test(str);
}

// Extract parameter values from URL
function extractParamValues(url) {
    var results = [];
    var qIdx = url.indexOf("?");
    if (qIdx === -1) return results;

    var queryStr = url.substring(qIdx + 1);
    var hashIdx = queryStr.indexOf("#");
    if (hashIdx !== -1) queryStr = queryStr.substring(0, hashIdx);

    var pairs = queryStr.split("&");
    for (var i = 0; i < pairs.length; i++) {
        var eqIdx = pairs[i].indexOf("=");
        if (eqIdx > 0) {
            results.push({
                name: pairs[i].substring(0, eqIdx),
                value: pairs[i].substring(eqIdx + 1)
            });
        }
    }
    return results;
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        if (!req || !req.url) return;

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);

        // Skip static assets
        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return;

        var params = extractParamValues(url);

        for (var p = 0; p < params.length; p++) {
            var param = params[p];
            var decodedValue = helpers.urlDecode(param.value);

            // Detect base64-encoded parameters
            if (isLikelyBase64(decodedValue) && decodedValue.length >= 12) {
                var b64Key = host + ":b64:" + param.name;
                if (!seenFindings[b64Key]) {
                    seenFindings[b64Key] = true;
                    var decoded = "";
                    try {
                        decoded = helpers.base64Decode(decodedValue.replace(/-/g, "+").replace(/_/g, "/"));
                    } catch (e) {
                        decoded = "(decode failed)";
                    }
                    callbacks.printOutput("[Hackvertor] Base64-encoded parameter '" + param.name + "' at " + url +
                        "\n  Encoded: " + decodedValue.substring(0, 60) +
                        "\n  Decoded: " + decoded.substring(0, 100) +
                        "\n  Try: Modify decoded value, re-encode, and replay");
                }
            }

            // Detect URL-encoded values (double encoding opportunity)
            if (param.value !== decodedValue && param.value.indexOf("%") !== -1) {
                var urlEncKey = host + ":urlenc:" + param.name;
                if (!seenFindings[urlEncKey]) {
                    seenFindings[urlEncKey] = true;
                    var doubleEncoded = helpers.urlEncode(param.value);
                    callbacks.printOutput("[Hackvertor] URL-encoded parameter '" + param.name + "' at " + url +
                        "\n  Current: " + param.value.substring(0, 60) +
                        "\n  Decoded: " + decodedValue.substring(0, 60) +
                        "\n  Double-encoded: " + doubleEncoded.substring(0, 60) +
                        "\n  Try: Double-encode to bypass WAF/filters");
                }
            }

            // Detect hex-encoded values
            if (isLikelyHex(decodedValue) && decodedValue.length >= 16) {
                var hexKey = host + ":hex:" + param.name;
                if (!seenFindings[hexKey]) {
                    seenFindings[hexKey] = true;
                    // Try to decode hex to ASCII
                    var hexDecoded = "";
                    for (var h = 0; h < decodedValue.length; h += 2) {
                        var charCode = parseInt(decodedValue.substring(h, h + 2), 16);
                        if (charCode >= 32 && charCode <= 126) {
                            hexDecoded = hexDecoded + String.fromCharCode(charCode);
                        } else {
                            hexDecoded = hexDecoded + ".";
                        }
                    }
                    callbacks.printOutput("[Hackvertor] Hex-encoded parameter '" + param.name + "' at " + url +
                        "\n  Hex: " + decodedValue.substring(0, 60) +
                        "\n  ASCII: " + hexDecoded.substring(0, 60) +
                        "\n  Try: Modify hex payload for injection testing");
                }
            }
        }

        // Check headers for encoded values
        if (req.headers) {
            var headerKeys = Object.keys(req.headers);
            for (var hi = 0; hi < headerKeys.length; hi++) {
                var headerName = headerKeys[hi];
                var headerVal = req.headers[headerName];
                if (!headerVal || headerVal.length < 12) continue;

                // Skip standard headers
                var lowerHeader = headerName.toLowerCase();
                if (lowerHeader === "host" || lowerHeader === "user-agent" || lowerHeader === "accept" || lowerHeader === "accept-encoding" || lowerHeader === "accept-language" || lowerHeader === "connection") continue;

                // Check for base64 in authorization/custom headers
                if (lowerHeader === "authorization") {
                    var authParts = headerVal.split(" ");
                    if (authParts.length === 2 && authParts[0].toLowerCase() === "basic") {
                        var basicKey = host + ":basic_auth";
                        if (!seenFindings[basicKey]) {
                            seenFindings[basicKey] = true;
                            var creds = "";
                            try {
                                creds = helpers.base64Decode(authParts[1]);
                            } catch (e) {
                                creds = "(decode failed)";
                            }
                            callbacks.printOutput("[Hackvertor] Basic Auth header detected at " + url +
                                "\n  Encoded: " + authParts[1].substring(0, 40) +
                                "\n  Decoded: " + creds.substring(0, 40) +
                                "\n  Try: Test with different credentials or encoding schemes");
                        }
                    }
                }

                // Check custom headers for base64
                if (isLikelyBase64(headerVal) && headerVal.length >= 20) {
                    var hdrB64Key = host + ":hdr_b64:" + headerName;
                    if (!seenFindings[hdrB64Key]) {
                        seenFindings[hdrB64Key] = true;
                        callbacks.printOutput("[Hackvertor] Base64-encoded header '" + headerName + "' at " + url +
                            "\n  Value: " + headerVal.substring(0, 60) +
                            "\n  Try: Decode, modify, re-encode");
                    }
                }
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
    },

    responseReceived: function(req, resp) {
        // Response encoding detection handled in request phase
    }
});

callbacks.addContextMenuItem("Encode / Decode Selection", "scan");
callbacks.addContextMenuItem("Detect Encoding Layers", "test-encoding");
callbacks.printOutput("[Hackvertor] Extension loaded — detecting encoding opportunities in proxied traffic");
