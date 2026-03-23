// Highlighter Extractor — Sensitive data pattern detection in responses
// Checks responses for credit cards, SSNs, emails, phone numbers, internal IPs, and JWTs.

registerExtenderCallbacks({
    extensionName: "Highlighter Extractor",
    extensionDescription: "Detects sensitive data patterns in HTTP responses including credit cards, SSNs, JWTs, and internal IPs",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

var sensitivePatterns = [
    {
        name: "Visa Card Number",
        pattern: /\b4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b/g,
        severity: "medium",
        remediation: "Ensure credit card numbers are masked/tokenized in all responses. PCI DSS requires masking all but last 4 digits."
    },
    {
        name: "MasterCard Number",
        pattern: /\b5[1-5][0-9]{2}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b/g,
        severity: "medium",
        remediation: "Ensure credit card numbers are masked/tokenized in all responses. PCI DSS requires masking all but last 4 digits."
    },
    {
        name: "Amex Card Number",
        pattern: /\b3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}\b/g,
        severity: "medium",
        remediation: "Ensure credit card numbers are masked/tokenized in all responses. PCI DSS requires masking all but last 4 digits."
    },
    {
        name: "SSN Pattern",
        pattern: /\b[0-9]{3}[\-\s][0-9]{2}[\-\s][0-9]{4}\b/g,
        severity: "medium",
        remediation: "Social Security Numbers must never appear in HTTP responses. Mask or remove entirely."
    },
    {
        name: "Email Address",
        pattern: /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g,
        severity: "info",
        remediation: "Review whether email addresses in responses constitute PII exposure."
    },
    {
        name: "US Phone Number",
        pattern: /\b(?:\+?1[\s\-]?)?(?:\(?[0-9]{3}\)?[\s\-]?)[0-9]{3}[\s\-]?[0-9]{4}\b/g,
        severity: "info",
        remediation: "Review whether phone numbers in responses constitute PII exposure."
    },
    {
        name: "Internal IP (10.x.x.x)",
        pattern: /\b10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration for information leakage."
    },
    {
        name: "Internal IP (172.16-31.x.x)",
        pattern: /\b172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration for information leakage."
    },
    {
        name: "Internal IP (192.168.x.x)",
        pattern: /\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b/g,
        severity: "medium",
        remediation: "Internal IP addresses should not be exposed in responses. Review server configuration for information leakage."
    },
    {
        name: "JWT Token",
        pattern: /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+/g,
        severity: "medium",
        remediation: "JWT tokens in response bodies may enable session hijacking. Ensure tokens are only transmitted via secure headers."
    }
];

function luhnCheck(num) {
    var digits = num.replace(/[\s\-]/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    var sum = 0;
    var alternate = false;
    for (var i = digits.length - 1; i >= 0; i--) {
        var n = parseInt(digits.charAt(i), 10);
        if (isNaN(n)) return false;
        if (alternate) {
            n = n * 2;
            if (n > 9) n = n - 9;
        }
        sum = sum + n;
        alternate = !alternate;
    }
    return (sum % 10 === 0);
}

callbacks.addProxyListener({
    requestReceived: function(req, resp) {
        // No request processing needed
    },

    responseReceived: function(req, resp) {
        if (!resp || !resp.body) return;
        if (!req || !req.url) return;

        var body = resp.body;
        if (body.length < 10) return;

        var url = req.url;
        var findings = [];

        for (var i = 0; i < sensitivePatterns.length; i++) {
            var sp = sensitivePatterns[i];
            var regex = sp.pattern;
            regex.lastIndex = 0;

            var match;
            var matchValues = [];
            var count = 0;

            while ((match = regex.exec(body)) !== null && count < 5) {
                var value = match[0];

                if (sp.name.indexOf("Card") !== -1) {
                    if (!luhnCheck(value)) continue;
                }

                if (value.length > 50) {
                    value = value.substring(0, 50) + "...";
                }
                matchValues.push(value);
                count++;
            }

            if (matchValues.length > 0) {
                findings.push({
                    type: sp.name,
                    values: matchValues,
                    severity: sp.severity,
                    remediation: sp.remediation
                });
            }
        }

        if (findings.length > 0) {
            for (var f = 0; f < findings.length; f++) {
                var finding = findings[f];
                var masked = [];
                for (var m = 0; m < finding.values.length; m++) {
                    var v = finding.values[m];
                    if (finding.type.indexOf("Card") !== -1 || finding.type.indexOf("SSN") !== -1) {
                        if (v.length > 4) {
                            masked.push("***" + v.substring(v.length - 4));
                        } else {
                            masked.push("***");
                        }
                    } else {
                        masked.push(v);
                    }
                }
                callbacks.printOutput("[Highlighter] " + finding.type + " detected at " + url + ": " + masked.join(", "));
            }
        }
    }
});

callbacks.addContextMenuItem("Extract Sensitive Highlights", "scan");
callbacks.addContextMenuItem("Find Regex Pattern in Response", "pattern-match");
callbacks.printOutput("[Highlighter Extractor] Extension loaded — scanning responses for sensitive data patterns");
