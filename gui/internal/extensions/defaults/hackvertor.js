// Hackvertor — Active encoding/decoding workbench + passive encoding detection
// Active: Encode/decode context menus for 13+ formats, WAF bypass encoder, encoding chains.
// Passive: Detects base64, URL encoding, double-encoding, hex, unicode escapes in proxied traffic.

registerExtenderCallbacks({
    extensionName: "Hackvertor",
    extensionDescription: "Active encoding/decoding workbench with 13+ formats, WAF bypass encoder, encoding chains, and passive encoding detection",
    extensionVersion: "3.0.0",
    extensionAuthor: "Pry"
});

// ========== ENCODING/DECODING FUNCTIONS (pure JS, ES5) ==========

// --- Base64 ---
var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function b64Encode(str) {
    return helpers.base64Encode(str);
}

function b64Decode(str) {
    return helpers.base64Decode(str);
}

// --- Base64URL ---
function base64urlEncode(str) {
    var b64 = helpers.base64Encode(str);
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlDecode(str) {
    var b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) {
        b64 = b64 + "=";
    }
    return helpers.base64Decode(b64);
}

// --- URL Encode ---
function urlEncode(str) {
    return helpers.urlEncode(str);
}

function urlDecode(str) {
    return helpers.urlDecode(str);
}

// --- Double URL Encode ---
function doubleUrlEncode(str) {
    return helpers.urlEncode(helpers.urlEncode(str));
}

function doubleUrlDecode(str) {
    return helpers.urlDecode(helpers.urlDecode(str));
}

// --- HTML Entities (Decimal) ---
function htmlEntityDecEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        result = result + "&#" + str.charCodeAt(i) + ";";
    }
    return result;
}

function htmlEntityDecDecode(str) {
    return str.replace(/&#(\d+);/g, function(match, code) {
        return String.fromCharCode(parseInt(code, 10));
    });
}

// --- HTML Entities (Hex) ---
function htmlEntityHexEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        result = result + "&#x" + str.charCodeAt(i).toString(16) + ";";
    }
    return result;
}

function htmlEntityHexDecode(str) {
    return str.replace(/&#x([0-9a-fA-F]+);/g, function(match, hex) {
        return String.fromCharCode(parseInt(hex, 16));
    });
}

// --- Hex Encode/Decode ---
function hexEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        var hex = str.charCodeAt(i).toString(16);
        if (hex.length < 2) hex = "0" + hex;
        result = result + hex;
    }
    return result;
}

function hexDecode(str) {
    var result = "";
    var clean = str.replace(/\s+/g, "").replace(/^0x/i, "");
    for (var i = 0; i < clean.length; i += 2) {
        var code = parseInt(clean.substring(i, i + 2), 16);
        if (!isNaN(code) && code >= 0 && code <= 127) {
            result = result + String.fromCharCode(code);
        } else {
            result = result + ".";
        }
    }
    return result;
}

// --- Unicode Escapes (\uXXXX) ---
function unicodeEscapeEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        var hex = str.charCodeAt(i).toString(16);
        while (hex.length < 4) hex = "0" + hex;
        result = result + "\\u" + hex;
    }
    return result;
}

function unicodeEscapeDecode(str) {
    return str.replace(/\\u([0-9a-fA-F]{4})/g, function(match, hex) {
        return String.fromCharCode(parseInt(hex, 16));
    });
}

// --- Unicode Escapes (%uXXXX) ---
function unicodePercentEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        var hex = str.charCodeAt(i).toString(16);
        while (hex.length < 4) hex = "0" + hex;
        result = result + "%u" + hex;
    }
    return result;
}

function unicodePercentDecode(str) {
    return str.replace(/%u([0-9a-fA-F]{4})/g, function(match, hex) {
        return String.fromCharCode(parseInt(hex, 16));
    });
}

// --- Octal ---
function octalEncode(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        var oct = str.charCodeAt(i).toString(8);
        while (oct.length < 3) oct = "0" + oct;
        result = result + "\\" + oct;
    }
    return result;
}

function octalDecode(str) {
    return str.replace(/\\([0-7]{1,3})/g, function(match, oct) {
        return String.fromCharCode(parseInt(oct, 8));
    });
}

// --- Binary ---
function binaryEncode(str) {
    var result = [];
    for (var i = 0; i < str.length; i++) {
        var bin = str.charCodeAt(i).toString(2);
        while (bin.length < 8) bin = "0" + bin;
        result.push(bin);
    }
    return result.join(" ");
}

function binaryDecode(str) {
    var result = "";
    var parts = str.split(/\s+/);
    for (var i = 0; i < parts.length; i++) {
        if (parts[i].length > 0) {
            result = result + String.fromCharCode(parseInt(parts[i], 2));
        }
    }
    return result;
}

// --- ROT13 ---
function rot13(str) {
    var result = "";
    for (var i = 0; i < str.length; i++) {
        var c = str.charCodeAt(i);
        if (c >= 65 && c <= 90) {
            result = result + String.fromCharCode(((c - 65 + 13) % 26) + 65);
        } else if (c >= 97 && c <= 122) {
            result = result + String.fromCharCode(((c - 97 + 13) % 26) + 97);
        } else {
            result = result + str.charAt(i);
        }
    }
    return result;
}

// --- Base32 ---
var B32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(str) {
    var bits = "";
    for (var i = 0; i < str.length; i++) {
        var bin = str.charCodeAt(i).toString(2);
        while (bin.length < 8) bin = "0" + bin;
        bits = bits + bin;
    }
    // Pad bits to multiple of 5
    while (bits.length % 5 !== 0) {
        bits = bits + "0";
    }
    var result = "";
    for (var j = 0; j < bits.length; j += 5) {
        var chunk = bits.substring(j, j + 5);
        result = result + B32_CHARS.charAt(parseInt(chunk, 2));
    }
    // Add padding to multiple of 8
    while (result.length % 8 !== 0) {
        result = result + "=";
    }
    return result;
}

function base32Decode(str) {
    var clean = str.replace(/=+$/, "").toUpperCase();
    var bits = "";
    for (var i = 0; i < clean.length; i++) {
        var idx = B32_CHARS.indexOf(clean.charAt(i));
        if (idx === -1) continue;
        var bin = idx.toString(2);
        while (bin.length < 5) bin = "0" + bin;
        bits = bits + bin;
    }
    var result = "";
    for (var j = 0; j + 8 <= bits.length; j += 8) {
        var byte = bits.substring(j, j + 8);
        result = result + String.fromCharCode(parseInt(byte, 2));
    }
    return result;
}

// ========== ENCODING REGISTRY ==========

var ENCODERS = {
    "base64": { encode: b64Encode, decode: b64Decode, name: "Base64" },
    "base64url": { encode: base64urlEncode, decode: base64urlDecode, name: "Base64URL" },
    "url": { encode: urlEncode, decode: urlDecode, name: "URL Encode" },
    "double-url": { encode: doubleUrlEncode, decode: doubleUrlDecode, name: "Double URL Encode" },
    "html-dec": { encode: htmlEntityDecEncode, decode: htmlEntityDecDecode, name: "HTML Entities (Decimal)" },
    "html-hex": { encode: htmlEntityHexEncode, decode: htmlEntityHexDecode, name: "HTML Entities (Hex)" },
    "hex": { encode: hexEncode, decode: hexDecode, name: "Hex" },
    "unicode-escape": { encode: unicodeEscapeEncode, decode: unicodeEscapeDecode, name: "Unicode (\\uXXXX)" },
    "unicode-percent": { encode: unicodePercentEncode, decode: unicodePercentDecode, name: "Unicode (%uXXXX)" },
    "octal": { encode: octalEncode, decode: octalDecode, name: "Octal" },
    "binary": { encode: binaryEncode, decode: binaryDecode, name: "Binary" },
    "rot13": { encode: rot13, decode: rot13, name: "ROT13" },
    "base32": { encode: base32Encode, decode: base32Decode, name: "Base32" }
};

// ========== AUTO-DETECT DECODING ==========

function autoDetectAndDecode(str) {
    if (!str || str.length === 0) return { encoding: "none", decoded: str };

    // Check double URL encoding first
    if (str.indexOf("%25") !== -1) {
        try {
            var singlePass = helpers.urlDecode(str);
            if (singlePass.indexOf("%") !== -1) {
                var doublePass = helpers.urlDecode(singlePass);
                if (doublePass !== singlePass) {
                    return { encoding: "double-url", decoded: doublePass };
                }
            }
        } catch (e) { /* ignore */ }
    }

    // Check URL encoding
    if (str.indexOf("%") !== -1 && /%.{2}/.test(str)) {
        try {
            var urlDecoded = helpers.urlDecode(str);
            if (urlDecoded !== str) {
                return { encoding: "url", decoded: urlDecoded };
            }
        } catch (e) { /* ignore */ }
    }

    // Check base64url
    if (/^[A-Za-z0-9\-_]+$/.test(str) && str.length >= 4) {
        try {
            var b64uDecoded = base64urlDecode(str);
            if (b64uDecoded && b64uDecoded.length > 0 && /[\x20-\x7E]/.test(b64uDecoded)) {
                return { encoding: "base64url", decoded: b64uDecoded };
            }
        } catch (e) { /* ignore */ }
    }

    // Check base64
    if (/^[A-Za-z0-9+\/]+=*$/.test(str) && str.length >= 4 && str.length % 4 === 0) {
        try {
            var b64Decoded = helpers.base64Decode(str);
            if (b64Decoded && b64Decoded.length > 0) {
                var printable = 0;
                for (var i = 0; i < b64Decoded.length && i < 50; i++) {
                    var c = b64Decoded.charCodeAt(i);
                    if ((c >= 32 && c <= 126) || c === 10 || c === 13 || c === 9) printable++;
                }
                if (printable / Math.min(b64Decoded.length, 50) > 0.7) {
                    return { encoding: "base64", decoded: b64Decoded };
                }
            }
        } catch (e) { /* ignore */ }
    }

    // Check base32
    if (/^[A-Z2-7]+=*$/.test(str.toUpperCase()) && str.length >= 8) {
        try {
            var b32Decoded = base32Decode(str);
            if (b32Decoded && b32Decoded.length > 0) {
                return { encoding: "base32", decoded: b32Decoded };
            }
        } catch (e) { /* ignore */ }
    }

    // Check HTML entities (decimal)
    if (/&#\d+;/.test(str)) {
        return { encoding: "html-dec", decoded: htmlEntityDecDecode(str) };
    }

    // Check HTML entities (hex)
    if (/&#x[0-9a-fA-F]+;/.test(str)) {
        return { encoding: "html-hex", decoded: htmlEntityHexDecode(str) };
    }

    // Check unicode escapes (\uXXXX)
    if (/\\u[0-9a-fA-F]{4}/.test(str)) {
        return { encoding: "unicode-escape", decoded: unicodeEscapeDecode(str) };
    }

    // Check unicode percent escapes (%uXXXX)
    if (/%u[0-9a-fA-F]{4}/.test(str)) {
        return { encoding: "unicode-percent", decoded: unicodePercentDecode(str) };
    }

    // Check hex (even-length, all hex chars)
    if (/^[0-9a-fA-F]+$/.test(str) && str.length >= 8 && str.length % 2 === 0) {
        return { encoding: "hex", decoded: hexDecode(str) };
    }

    // Check octal
    if (/^(\\[0-7]{1,3})+$/.test(str)) {
        return { encoding: "octal", decoded: octalDecode(str) };
    }

    // Check binary
    if (/^[01]{8}(\s[01]{8})*$/.test(str)) {
        return { encoding: "binary", decoded: binaryDecode(str) };
    }

    return { encoding: "none", decoded: str };
}

// ========== CONTEXT MENU: ENCODE SELECTION ==========

var encoderNames = Object.keys(ENCODERS);
for (var ei = 0; ei < encoderNames.length; ei++) {
    (function(encKey) {
        var enc = ENCODERS[encKey];
        var menuLabel = "Encode: " + enc.name;
        var actionId = "encode-" + encKey;

        callbacks.addContextMenuItem(menuLabel, actionId);
        callbacks.registerContextMenuHandler(actionId, function(targetURL, requestData) {
            var body = (requestData && requestData.body) ? requestData.body : "";
            if (!body) {
                callbacks.printOutput("[Hackvertor] No request body to encode.");
                return null;
            }

            callbacks.printOutput("\n[Hackvertor] === Encode: " + enc.name + " ===");
            callbacks.printOutput("[Hackvertor] Input: " + body.substring(0, 200));

            try {
                var encoded = enc.encode(body);
                callbacks.printOutput("[Hackvertor] Output: " + encoded.substring(0, 500));
                callbacks.printOutput("[Hackvertor] Full length: " + encoded.length + " chars");
            } catch (e) {
                callbacks.printError("[Hackvertor] Encoding failed: " + e);
            }
            return null;
        });
    })(encoderNames[ei]);
}

// ========== CONTEXT MENU: DECODE SELECTION ==========

callbacks.addContextMenuItem("Decode Selection (Auto-Detect)", "decode-auto");
callbacks.registerContextMenuHandler("decode-auto", function(targetURL, requestData) {
    var body = (requestData && requestData.body) ? requestData.body : "";
    if (!body) {
        callbacks.printOutput("[Hackvertor] No request body to decode.");
        return null;
    }

    callbacks.printOutput("\n[Hackvertor] === Auto-Detect Decode ===");
    callbacks.printOutput("[Hackvertor] Input: " + body.substring(0, 200));

    var result = autoDetectAndDecode(body);
    if (result.encoding === "none") {
        callbacks.printOutput("[Hackvertor] Could not detect encoding. Trying all decoders...");
        var decoderNames = Object.keys(ENCODERS);
        for (var di = 0; di < decoderNames.length; di++) {
            try {
                var decoded = ENCODERS[decoderNames[di]].decode(body);
                if (decoded && decoded !== body && decoded.length > 0) {
                    callbacks.printOutput("[Hackvertor] " + ENCODERS[decoderNames[di]].name + ": " + decoded.substring(0, 200));
                }
            } catch (e) {
                // skip failed decoders
            }
        }
    } else {
        callbacks.printOutput("[Hackvertor] Detected encoding: " + result.encoding);
        callbacks.printOutput("[Hackvertor] Decoded: " + result.decoded.substring(0, 500));

        // Try recursive decode
        var current = result.decoded;
        var depth = 1;
        while (depth < 5) {
            var next = autoDetectAndDecode(current);
            if (next.encoding === "none" || next.decoded === current) break;
            depth++;
            callbacks.printOutput("[Hackvertor] Layer " + depth + " (" + next.encoding + "): " + next.decoded.substring(0, 500));
            current = next.decoded;
        }
    }

    callbacks.printOutput("[Hackvertor] === Decode complete ===\n");
    return null;
});

// Explicit decode for each format
for (var di = 0; di < encoderNames.length; di++) {
    (function(decKey) {
        var dec = ENCODERS[decKey];
        var menuLabel = "Decode: " + dec.name;
        var actionId = "decode-" + decKey;

        callbacks.addContextMenuItem(menuLabel, actionId);
        callbacks.registerContextMenuHandler(actionId, function(targetURL, requestData) {
            var body = (requestData && requestData.body) ? requestData.body : "";
            if (!body) {
                callbacks.printOutput("[Hackvertor] No request body to decode.");
                return null;
            }

            callbacks.printOutput("\n[Hackvertor] === Decode: " + dec.name + " ===");
            callbacks.printOutput("[Hackvertor] Input: " + body.substring(0, 200));

            try {
                var decoded = dec.decode(body);
                callbacks.printOutput("[Hackvertor] Output: " + decoded.substring(0, 500));
                callbacks.printOutput("[Hackvertor] Full length: " + decoded.length + " chars");
            } catch (e) {
                callbacks.printError("[Hackvertor] Decoding failed: " + e);
            }
            return null;
        });
    })(encoderNames[di]);
}

// ========== CONTEXT MENU: WAF BYPASS ENCODER ==========

callbacks.addContextMenuItem("WAF Bypass Encoder", "waf-bypass");
callbacks.registerContextMenuHandler("waf-bypass", function(targetURL, requestData) {
    var body = (requestData && requestData.body) ? requestData.body : "";
    var payload = body || "<script>alert(1)</script>";

    callbacks.printOutput("\n[Hackvertor] === WAF Bypass Encoder ===");
    callbacks.printOutput("[Hackvertor] Payload: " + payload.substring(0, 100));

    // Detect WAF from response headers
    var wafDetected = "unknown";
    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var resp = helpers.makeHttpRequest("GET", targetURL, headers, "");
    if (resp && resp.headers) {
        var respHdrKeys = Object.keys(resp.headers);
        for (var h = 0; h < respHdrKeys.length; h++) {
            var hdrName = respHdrKeys[h].toLowerCase();
            var hdrVal = (resp.headers[respHdrKeys[h]] || "").toLowerCase();
            if (hdrName === "server" && hdrVal.indexOf("cloudflare") !== -1) wafDetected = "cloudflare";
            if (hdrName === "cf-ray") wafDetected = "cloudflare";
            if (hdrName === "x-amzn-waf" || hdrVal.indexOf("awswaf") !== -1) wafDetected = "aws";
            if (hdrName === "server" && hdrVal.indexOf("mod_security") !== -1) wafDetected = "modsecurity";
            if (hdrName === "x-sucuri" || hdrVal.indexOf("sucuri") !== -1) wafDetected = "sucuri";
            if (hdrName === "server" && hdrVal.indexOf("akamai") !== -1) wafDetected = "akamai";
            if (hdrVal.indexOf("incapsula") !== -1) wafDetected = "imperva";
        }
    }

    callbacks.printOutput("[Hackvertor] Detected WAF: " + wafDetected);

    // Define WAF-specific bypass chains
    var bypassChains = {
        "cloudflare": [
            { name: "Double URL + Unicode normalization", steps: ["url", "url"] },
            { name: "Unicode escapes", steps: ["unicode-percent"] },
            { name: "HTML hex entities + URL encode", steps: ["html-hex", "url"] },
            { name: "Base64 payload wrapper", steps: ["base64"] }
        ],
        "aws": [
            { name: "Case variation + HTML entities", steps: ["html-dec"] },
            { name: "Unicode percent escapes", steps: ["unicode-percent"] },
            { name: "Double URL encode", steps: ["double-url"] },
            { name: "Hex encode + URL encode", steps: ["hex", "url"] }
        ],
        "modsecurity": [
            { name: "Hex encoding", steps: ["hex"] },
            { name: "HTML hex entities", steps: ["html-hex"] },
            { name: "Base64 + URL encode", steps: ["base64", "url"] },
            { name: "Octal encoding", steps: ["octal"] },
            { name: "Unicode escapes", steps: ["unicode-escape"] }
        ],
        "sucuri": [
            { name: "Double URL + HTML decimal", steps: ["html-dec", "url", "url"] },
            { name: "Base64URL encoding", steps: ["base64url"] },
            { name: "Hex + URL encode", steps: ["hex", "url"] }
        ],
        "akamai": [
            { name: "Unicode percent + URL encode", steps: ["unicode-percent", "url"] },
            { name: "HTML hex + double URL", steps: ["html-hex", "url", "url"] },
            { name: "Base32 encoding", steps: ["base32"] }
        ],
        "imperva": [
            { name: "Double URL encode", steps: ["double-url"] },
            { name: "HTML decimal entities", steps: ["html-dec"] },
            { name: "Unicode escape + URL", steps: ["unicode-escape", "url"] }
        ],
        "unknown": [
            { name: "Double URL encode", steps: ["double-url"] },
            { name: "HTML decimal entities", steps: ["html-dec"] },
            { name: "HTML hex entities", steps: ["html-hex"] },
            { name: "Unicode escapes (\\u)", steps: ["unicode-escape"] },
            { name: "Unicode escapes (%u)", steps: ["unicode-percent"] },
            { name: "Hex + URL encode", steps: ["hex", "url"] },
            { name: "Base64 + URL encode", steps: ["base64", "url"] },
            { name: "Octal encoding", steps: ["octal"] }
        ]
    };

    var chains = bypassChains[wafDetected] || bypassChains["unknown"];

    for (var c = 0; c < chains.length; c++) {
        var chain = chains[c];
        var current = payload;

        for (var s = 0; s < chain.steps.length; s++) {
            var encoder = ENCODERS[chain.steps[s]];
            if (encoder) {
                try {
                    current = encoder.encode(current);
                } catch (e) {
                    current = "(encoding failed)";
                    break;
                }
            }
        }

        callbacks.printOutput("[Hackvertor] " + chain.name + ": " + current.substring(0, 300));
    }

    // Also generate case variation for script-based payloads
    if (payload.indexOf("<script") !== -1 || payload.indexOf("<SCRIPT") !== -1) {
        var caseVar = "";
        for (var cv = 0; cv < payload.length; cv++) {
            if (cv % 2 === 0) {
                caseVar = caseVar + payload.charAt(cv).toUpperCase();
            } else {
                caseVar = caseVar + payload.charAt(cv).toLowerCase();
            }
        }
        callbacks.printOutput("[Hackvertor] Case variation: " + caseVar);
    }

    callbacks.printOutput("[Hackvertor] === WAF Bypass Encoder complete ===\n");
    return null;
});

// ========== CONTEXT MENU: ENCODING CHAIN ==========

callbacks.addContextMenuItem("Encoding Chain", "encoding-chain");
callbacks.registerContextMenuHandler("encoding-chain", function(targetURL, requestData) {
    var body = (requestData && requestData.body) ? requestData.body : "";
    if (!body) {
        callbacks.printOutput("[Hackvertor] No request body to encode.");
        return null;
    }

    callbacks.printOutput("\n[Hackvertor] === Encoding Chain ===");
    callbacks.printOutput("[Hackvertor] Input: " + body.substring(0, 200));
    callbacks.printOutput("[Hackvertor] Applying common multi-step chains:");

    var chains = [
        { name: "Base64 -> URL Encode", steps: ["base64", "url"] },
        { name: "URL Encode -> Base64", steps: ["url", "base64"] },
        { name: "Hex -> Base64", steps: ["hex", "base64"] },
        { name: "HTML Dec -> URL Encode", steps: ["html-dec", "url"] },
        { name: "HTML Hex -> Base64", steps: ["html-hex", "base64"] },
        { name: "Base64 -> URL Encode -> Base64", steps: ["base64", "url", "base64"] },
        { name: "Unicode -> URL Encode", steps: ["unicode-escape", "url"] },
        { name: "ROT13 -> Base64", steps: ["rot13", "base64"] },
        { name: "Double URL Encode -> Base64", steps: ["double-url", "base64"] },
        { name: "Base32 -> URL Encode", steps: ["base32", "url"] }
    ];

    for (var c = 0; c < chains.length; c++) {
        var chain = chains[c];
        var current = body;
        var failed = false;

        for (var s = 0; s < chain.steps.length; s++) {
            var encoder = ENCODERS[chain.steps[s]];
            if (encoder) {
                try {
                    current = encoder.encode(current);
                } catch (e) {
                    failed = true;
                    break;
                }
            }
        }

        if (!failed) {
            callbacks.printOutput("[Hackvertor] " + chain.name + ": " + current.substring(0, 300));
        }
    }

    callbacks.printOutput("[Hackvertor] === Encoding Chain complete ===\n");
    return null;
});

// ========== CONTEXT MENU: DETECT ENCODING CHAINS ==========

callbacks.addContextMenuItem("Detect Encoding Chains", "detect-encoding");
callbacks.registerContextMenuHandler("detect-encoding", function(targetURL, requestData) {
    callbacks.printOutput("\n[Hackvertor] === Detecting Encoding Chains on " + targetURL + " ===");

    var headers = (requestData && requestData.headers) ? requestData.headers : {};
    var body = (requestData && requestData.body) ? requestData.body : "";

    var params = extractParamValues(targetURL);
    var encodedParams = 0;

    for (var i = 0; i < params.length; i++) {
        var param = params[i];
        var raw = param.value;
        var layers = [];
        var current = raw;
        var depth = 0;

        while (depth < 5) {
            var result = autoDetectAndDecode(current);
            if (result.encoding === "none" || result.decoded === current) break;
            layers.push(result.encoding);
            current = result.decoded;
            depth++;
        }

        if (layers.length > 0) {
            encodedParams++;
            callbacks.printOutput("[Hackvertor] Parameter '" + param.name + "': " + layers.join(" -> "));
            callbacks.printOutput("  Raw: " + raw.substring(0, 80));
            callbacks.printOutput("  Final decoded: " + current.substring(0, 80));
            if (layers.length >= 2) {
                callbacks.printOutput("  Multi-layer encoding detected -- good candidate for WAF bypass testing");
            }
        }
    }

    // Analyze body parameters
    if (body) {
        var bodyPairs = body.split("&");
        for (var b = 0; b < bodyPairs.length; b++) {
            var bEqIdx = bodyPairs[b].indexOf("=");
            if (bEqIdx > 0) {
                var bName = bodyPairs[b].substring(0, bEqIdx);
                var bValue = bodyPairs[b].substring(bEqIdx + 1);
                var bResult = autoDetectAndDecode(bValue);
                if (bResult.encoding !== "none") {
                    callbacks.printOutput("[Hackvertor] Body param '" + bName + "': " + bResult.encoding + " encoding detected");
                    callbacks.printOutput("  Decoded: " + bResult.decoded.substring(0, 80));
                    encodedParams++;
                }
            }
        }
    }

    if (encodedParams === 0) {
        callbacks.printOutput("[Hackvertor] Result: No encoded parameters detected.");
    } else {
        callbacks.printOutput("[Hackvertor] Result: " + encodedParams + " encoded parameter(s) found.");
    }
    callbacks.printOutput("[Hackvertor] === Encoding chain detection complete ===\n");
    return null;
});

// ========== PASSIVE: ENHANCED ENCODING DETECTION ==========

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

function isLikelyBase64(str) {
    if (str.length < 8) return false;
    if (str.length % 4 !== 0 && str.indexOf("=") === -1) {
        if (!/^[A-Za-z0-9+\/\-_]+={0,2}$/.test(str)) return false;
    } else {
        if (!/^[A-Za-z0-9+\/\-_]+=*$/.test(str)) return false;
    }
    if (/^[a-z]+$/i.test(str)) return false;
    return true;
}

function isLikelyHex(str) {
    if (str.length < 8 || str.length % 2 !== 0) return false;
    return /^[0-9a-fA-F]+$/.test(str);
}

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

            // Detect double-encoding
            if (param.value.indexOf("%25") !== -1) {
                var dblKey = host + ":dblenc:" + param.name;
                if (!seenFindings[dblKey]) {
                    seenFindings[dblKey] = true;
                    var singleDecoded = helpers.urlDecode(param.value);
                    var doubleDecoded2 = helpers.urlDecode(singleDecoded);
                    callbacks.printOutput("[Hackvertor] Double-encoded parameter '" + param.name + "' at " + url +
                        "\n  Raw: " + param.value.substring(0, 60) +
                        "\n  Single decode: " + singleDecoded.substring(0, 60) +
                        "\n  Double decode: " + doubleDecoded2.substring(0, 60) +
                        "\n  IMPORTANT: Double-encoding may bypass WAF/input filters");
                }
            }

            // Detect URL-encoded values (non-double)
            if (param.value !== decodedValue && param.value.indexOf("%") !== -1 && param.value.indexOf("%25") === -1) {
                var urlEncKey = host + ":urlenc:" + param.name;
                if (!seenFindings[urlEncKey]) {
                    seenFindings[urlEncKey] = true;
                    callbacks.printOutput("[Hackvertor] URL-encoded parameter '" + param.name + "' at " + url +
                        "\n  Current: " + param.value.substring(0, 60) +
                        "\n  Decoded: " + decodedValue.substring(0, 60) +
                        "\n  Try: Double-encode to bypass WAF/filters");
                }
            }

            // Detect unicode escapes (\uXXXX)
            if (/\\u[0-9a-fA-F]{4}/.test(decodedValue)) {
                var uniKey = host + ":unicode:" + param.name;
                if (!seenFindings[uniKey]) {
                    seenFindings[uniKey] = true;
                    var uniDecoded = unicodeEscapeDecode(decodedValue);
                    callbacks.printOutput("[Hackvertor] Unicode-escaped parameter '" + param.name + "' at " + url +
                        "\n  Encoded: " + decodedValue.substring(0, 60) +
                        "\n  Decoded: " + uniDecoded.substring(0, 60));
                }
            }

            // Detect unicode percent escapes (%uXXXX)
            if (/%u[0-9a-fA-F]{4}/.test(param.value)) {
                var uniPctKey = host + ":unipct:" + param.name;
                if (!seenFindings[uniPctKey]) {
                    seenFindings[uniPctKey] = true;
                    var uniPctDecoded = unicodePercentDecode(param.value);
                    callbacks.printOutput("[Hackvertor] Unicode percent-escaped parameter '" + param.name + "' at " + url +
                        "\n  Encoded: " + param.value.substring(0, 60) +
                        "\n  Decoded: " + uniPctDecoded.substring(0, 60));
                }
            }

            // Detect hex-encoded values
            if (isLikelyHex(decodedValue) && decodedValue.length >= 16) {
                var hexKey = host + ":hex:" + param.name;
                if (!seenFindings[hexKey]) {
                    seenFindings[hexKey] = true;
                    var hexDecoded = hexDecode(decodedValue);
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

                var lowerHeader = headerName.toLowerCase();
                if (lowerHeader === "host" || lowerHeader === "user-agent" || lowerHeader === "accept" || lowerHeader === "accept-encoding" || lowerHeader === "accept-language" || lowerHeader === "connection") continue;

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

callbacks.printOutput("[Hackvertor] v3 loaded — 13 encoders, auto-detect decode, WAF bypass, encoding chains, enhanced passive detection");
