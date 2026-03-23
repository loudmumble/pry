// Backup Finder — Backup file path generator
// For each URL, generates potential backup file paths suggesting active testing targets.

registerExtenderCallbacks({
    extensionName: "Backup Finder",
    extensionDescription: "Generates potential backup file paths for each URL to suggest active testing targets",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var seenPaths = {};

var backupSuffixes = [
    ".bak",
    ".old",
    ".orig",
    ".copy",
    "~",
    ".save",
    ".swp",
    ".tmp",
    ".backup",
    ".1",
    ".2"
];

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

function splitFilename(path) {
    var lastSlash = path.lastIndexOf("/");
    var dir = path.substring(0, lastSlash + 1);
    var filename = path.substring(lastSlash + 1);

    if (!filename) return null;

    var lastDot = filename.lastIndexOf(".");
    var name, ext;
    if (lastDot > 0) {
        name = filename.substring(0, lastDot);
        ext = filename.substring(lastDot);
    } else {
        name = filename;
        ext = "";
    }

    return {
        dir: dir,
        filename: filename,
        name: name,
        ext: ext
    };
}

function generateBackupPaths(path) {
    var parts = splitFilename(path);
    if (!parts) return [];

    var backups = [];

    for (var i = 0; i < backupSuffixes.length; i++) {
        var suffix = backupSuffixes[i];
        backups.push(parts.dir + parts.filename + suffix);
    }

    if (parts.ext) {
        backups.push(parts.dir + parts.name + ".bak" + parts.ext);

        backups.push(parts.dir + parts.name + "_backup" + parts.ext);
        backups.push(parts.dir + parts.name + "_old" + parts.ext);
        backups.push(parts.dir + parts.name + "_copy" + parts.ext);

        backups.push(parts.dir + "." + parts.filename + ".swp");
        backups.push(parts.dir + "." + parts.filename + "~");

        backups.push(parts.dir + parts.name + parts.ext + ".dist");
        backups.push(parts.dir + parts.name + parts.ext + ".sample");
    }

    return backups;
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!resp) return [];

        var url = req.url;
        var path = getPath(url);

        if (path === "/" || path === "") return [];

        if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$/i.test(path)) return [];

        var host = getHost(url);
        var pathKey = host + path;
        if (seenPaths[pathKey]) return [];
        seenPaths[pathKey] = true;

        var keys = Object.keys(seenPaths);
        if (keys.length > 1000) {
            var removeCount = keys.length - 800;
            for (var r = 0; r < removeCount; r++) {
                delete seenPaths[keys[r]];
            }
        }

        var backups = generateBackupPaths(path);
        if (backups.length === 0) return [];

        var baseUrl = getBaseUrl(url);
        var fullUrls = [];
        for (var i = 0; i < backups.length; i++) {
            fullUrls.push(baseUrl + backups[i]);
        }

        var display = fullUrls.slice(0, 15);
        var backupList = display.join("\n");
        if (fullUrls.length > 15) {
            backupList = backupList + "\n... and " + (fullUrls.length - 15) + " more";
        }

        callbacks.printOutput("[Backup Finder] Generated " + fullUrls.length + " backup candidates for " + path);

        return [{
            name: "Backup Finder: " + fullUrls.length + " potential backup files for " + path,
            detail: "For the URL " + url + ", the following backup file paths should be tested:\n" + backupList,
            severity: "info",
            confidence: "tentative",
            remediation: "Actively request these backup file paths to check for exposed backup files containing source code or sensitive data.",
            url: url
        }];
    }
});

callbacks.addContextMenuItem("Find Backup Files", "scan");
callbacks.addContextMenuItem("Generate Backup Path Wordlist", "wordlist");
callbacks.printOutput("[Backup Finder] Extension loaded — generating backup file paths for discovered URLs");
