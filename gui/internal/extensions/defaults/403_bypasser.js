// 403 Bypasser — Access control bypass technique suggester
// For 403/401 responses, suggests bypass techniques including header manipulation,
// path manipulation, HTTP method override, and protocol downgrade.

registerExtenderCallbacks({
    extensionName: "403 Bypasser",
    extensionDescription: "Suggests access control bypass techniques for 403/401 responses: header injection, path manipulation, method override",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenPaths = {};

function getHost(url) {
    var match = /^https?:\/\/([^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

function getPath(url) {
    var match = /^https?:\/\/[^\/]+(\/[^?#]*)/i.exec(url);
    return match ? match[1] : "/";
}

function getBaseUrl(url) {
    var match = /^(https?:\/\/[^\/\?#]+)/i.exec(url);
    return match ? match[1] : "";
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        // Only trigger on 403 Forbidden or 401 Unauthorized
        if (resp.status !== 403 && resp.status !== 401) return [];

        var url = req.url;
        var host = getHost(url);
        var path = getPath(url);
        var baseUrl = getBaseUrl(url);

        var pathKey = host + ":" + path;
        if (seenPaths[pathKey]) return [];
        seenPaths[pathKey] = true;

        var bypasses = [];

        // === Header-based bypasses ===
        var headerBypasses = [
            { header: "X-Forwarded-For", value: "127.0.0.1", desc: "Spoof internal IP via X-Forwarded-For" },
            { header: "X-Forwarded-For", value: "::1", desc: "IPv6 loopback via X-Forwarded-For" },
            { header: "X-Original-URL", value: path, desc: "Override URL via X-Original-URL (IIS/Nginx)" },
            { header: "X-Rewrite-URL", value: path, desc: "Override URL via X-Rewrite-URL (IIS)" },
            { header: "X-Custom-IP-Authorization", value: "127.0.0.1", desc: "Custom IP-based auth bypass" },
            { header: "X-Originating-IP", value: "127.0.0.1", desc: "Originating IP spoofing" },
            { header: "X-Remote-IP", value: "127.0.0.1", desc: "Remote IP spoofing" },
            { header: "X-Client-IP", value: "127.0.0.1", desc: "Client IP spoofing" },
            { header: "X-Real-IP", value: "127.0.0.1", desc: "Real IP header spoofing" },
            { header: "X-Host", value: "127.0.0.1", desc: "Host header override" },
            { header: "X-Forwarded-Host", value: "127.0.0.1", desc: "Forwarded host override" },
            { header: "Referer", value: baseUrl + "/", desc: "Add same-origin Referer header" }
        ];

        bypasses.push("=== Header-Based Bypasses ===");
        for (var h = 0; h < headerBypasses.length; h++) {
            var hb = headerBypasses[h];
            bypasses.push("  " + hb.header + ": " + hb.value + " — " + hb.desc);
        }

        // === Path manipulation bypasses ===
        var cleanPath = path.replace(/\/$/, "");
        var pathBypasses = [
            { path: cleanPath + "/.", desc: "Trailing dot" },
            { path: cleanPath + "/./", desc: "Dot-segment /./path" },
            { path: "/" + cleanPath.substring(1), desc: "Double leading slash //path" },
            { path: cleanPath + ";", desc: "Trailing semicolon" },
            { path: cleanPath + "%09", desc: "URL-encoded tab" },
            { path: cleanPath + "%20", desc: "URL-encoded space" },
            { path: cleanPath + "%00", desc: "Null byte" },
            { path: "/.;" + cleanPath, desc: "/.;/path bypass" },
            { path: cleanPath + "..;/", desc: "path..;/ traversal" },
            { path: cleanPath + "?", desc: "Trailing question mark" },
            { path: cleanPath + "#", desc: "Trailing hash" },
            { path: cleanPath + "//", desc: "Trailing double slash" },
            { path: cleanPath.toUpperCase(), desc: "UPPERCASE path" },
            { path: cleanPath + ".json", desc: "Add .json extension" },
            { path: cleanPath + ".html", desc: "Add .html extension" },
            { path: cleanPath + "/~", desc: "Tilde appended" }
        ];

        bypasses.push("\n=== Path Manipulation Bypasses ===");
        for (var p = 0; p < pathBypasses.length; p++) {
            var pb = pathBypasses[p];
            bypasses.push("  " + baseUrl + pb.path + " — " + pb.desc);
        }

        // === HTTP method override ===
        bypasses.push("\n=== HTTP Method Override ===");
        bypasses.push("  X-HTTP-Method-Override: GET — Override method via header");
        bypasses.push("  X-HTTP-Method: PUT — Alternative method override header");
        bypasses.push("  X-Method-Override: POST — Another method override variant");
        bypasses.push("  Try: OPTIONS, TRACE, PATCH, PUT, DELETE, HEAD — Alternative HTTP methods");

        // === Protocol downgrade ===
        if (url.indexOf("https://") === 0) {
            var httpUrl = "http://" + url.substring(8);
            bypasses.push("\n=== Protocol Downgrade ===");
            bypasses.push("  " + httpUrl + " — Try HTTP instead of HTTPS");
        }

        var bypassList = bypasses.join("\n");

        callbacks.printOutput("[403 Bypasser] Generated bypass candidates for " + resp.status + " at " + path);

        // Evict cache
        var keys = Object.keys(seenPaths);
        if (keys.length > 500) {
            var removeCount = keys.length - 400;
            for (var r = 0; r < removeCount; r++) {
                delete seenPaths[keys[r]];
            }
        }

        return [{
            name: "403 Bypass Candidates for " + path,
            detail: "The URL " + url + " returned HTTP " + resp.status + ". The following bypass techniques should be tested:\n\n" + bypassList,
            severity: "info",
            confidence: "tentative",
            remediation: "Test each bypass technique. If any returns a different status code or content, the access control may be bypassable. Ensure server-side authorization is enforced consistently.",
            url: url
        }];
    }
});

callbacks.addContextMenuItem("Try 403 Bypass Techniques", "scan");
callbacks.addContextMenuItem("Test HTTP Method Override", "test-method");
callbacks.addContextMenuItem("Test Path Manipulation", "test-path");
callbacks.printOutput("[403 Bypasser] Extension loaded — generating bypass candidates for 403/401 responses");
