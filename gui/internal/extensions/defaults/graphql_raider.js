// GraphQL Raider — Extended GraphQL analysis
// Detects GraphQL endpoints and checks for query complexity, field suggestion, alias batching, and mutation discovery.

registerExtenderCallbacks({
    extensionName: "GraphQL Raider",
    extensionDescription: "Extended GraphQL security analysis including query complexity limits, field suggestions, alias batching bypass, and mutation discovery",
    extensionVersion: "1.0.0",
    extensionAuthor: "Proteus"
});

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

var graphqlEndpoints = [
    /\/graphql/i,
    /\/gql/i,
    /\/graphiql/i,
    /\/v[0-9]+\/graphql/i,
    /\/api\/graphql/i,
    /\/query/i
];

function isGraphQLEndpoint(path) {
    for (var i = 0; i < graphqlEndpoints.length; i++) {
        if (graphqlEndpoints[i].test(path)) return true;
    }
    return false;
}

function isGraphQLRequest(req) {
    if (!req) return false;
    var path = req.path || "";
    if (isGraphQLEndpoint(path)) return true;

    // Check content-type
    var ct = getHeader(req.headers, "Content-Type");
    if (ct && ct.indexOf("application/graphql") !== -1) return true;

    // Check body for GraphQL query markers
    if (req.body) {
        if (req.body.indexOf('"query"') !== -1 && (req.body.indexOf("{") !== -1)) return true;
    }
    return false;
}

function safeJsonParse(str) {
    if (!str) return null;
    try {
        return JSON.parse(str);
    } catch (e) {
        return null;
    }
}

callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!isGraphQLRequest(req)) return [];

        var url = req.url;
        var path = req.path || "";
        var issues = [];

        // Parse request body for query
        var queryBody = safeJsonParse(req.body);
        var queryStr = "";
        if (queryBody && queryBody.query) {
            queryStr = queryBody.query;
        } else if (req.body) {
            queryStr = req.body;
        }

        // Parse response
        var respBody = resp ? safeJsonParse(resp.body) : null;

        // Check for field suggestion leaks (introspection-like behavior)
        if (resp && resp.body) {
            var body = resp.body;
            if (body.indexOf("Did you mean") !== -1 || body.indexOf("did you mean") !== -1) {
                var suggestions = [];
                var sugPattern = /[Dd]id you mean ["']?(\w+)["']?/g;
                sugPattern.lastIndex = 0;
                var sugMatch;
                while ((sugMatch = sugPattern.exec(body)) !== null) {
                    suggestions.push(sugMatch[1]);
                }

                issues.push({
                    name: "GraphQL Field Suggestion Leak",
                    detail: "GraphQL endpoint at " + url + " returns field suggestions in error messages. " +
                        "Suggested fields: " + suggestions.join(", ") + ". " +
                        "This leaks the schema structure even when introspection is disabled.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Disable field suggestion in production GraphQL configuration to prevent schema enumeration.",
                    url: url
                });
            }

            // Check for introspection query responses
            if (body.indexOf("__schema") !== -1 || body.indexOf("__type") !== -1) {
                issues.push({
                    name: "GraphQL Introspection Enabled",
                    detail: "GraphQL introspection is enabled at " + url + ". " +
                        "This allows attackers to enumerate the entire schema including types, fields, and mutations.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Disable introspection in production. Use tools like graphql-disable-introspection.",
                    url: url
                });
            }
        }

        // Check for alias-based batching (rate limit bypass)
        if (queryStr) {
            var aliasCount = 0;
            var aliasPattern = /\w+\s*:\s*\w+\s*\(/g;
            aliasPattern.lastIndex = 0;
            var aliasMatch;
            while ((aliasMatch = aliasPattern.exec(queryStr)) !== null) {
                aliasCount++;
            }

            if (aliasCount >= 3) {
                issues.push({
                    name: "GraphQL Alias-Based Batching Detected",
                    detail: "GraphQL request at " + url + " uses " + aliasCount + " aliases. " +
                        "Alias-based batching can bypass per-request rate limiting by executing multiple operations " +
                        "in a single request. Query excerpt: " + queryStr.substring(0, 200),
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Implement query complexity analysis and alias limits to prevent batching-based rate limit bypass.",
                    url: url
                });
            }
        }

        // Detect mutations
        if (queryStr && queryStr.indexOf("mutation") !== -1) {
            var mutationNames = [];
            var mutPattern = /mutation\s+(\w+)/g;
            mutPattern.lastIndex = 0;
            var mutMatch;
            while ((mutMatch = mutPattern.exec(queryStr)) !== null) {
                mutationNames.push(mutMatch[1]);
            }

            // Also look for mutation fields
            var fieldPattern = /\b(create|update|delete|remove|add|set|change|modify|insert|upsert)\w*/gi;
            fieldPattern.lastIndex = 0;
            var fieldMatch;
            var mutFields = [];
            while ((fieldMatch = fieldPattern.exec(queryStr)) !== null) {
                mutFields.push(fieldMatch[0]);
            }

            if (mutationNames.length > 0 || mutFields.length > 0) {
                issues.push({
                    name: "GraphQL Mutation Detected",
                    detail: "GraphQL mutation at " + url + ". " +
                        (mutationNames.length > 0 ? "Mutation names: " + mutationNames.join(", ") + ". " : "") +
                        (mutFields.length > 0 ? "Mutation fields: " + mutFields.join(", ") + ". " : "") +
                        "Verify proper authorization is enforced on all mutations.",
                    severity: "info",
                    confidence: "certain",
                    remediation: "Ensure all mutations require proper authentication and authorization. Implement input validation.",
                    url: url
                });
            }
        }

        // Check for query complexity issues (deeply nested queries)
        if (queryStr) {
            var braceDepth = 0;
            var maxDepth = 0;
            for (var c = 0; c < queryStr.length; c++) {
                if (queryStr.charAt(c) === "{") {
                    braceDepth++;
                    if (braceDepth > maxDepth) maxDepth = braceDepth;
                } else if (queryStr.charAt(c) === "}") {
                    braceDepth--;
                }
            }

            if (maxDepth >= 5) {
                issues.push({
                    name: "GraphQL Deep Query Nesting",
                    detail: "GraphQL query at " + url + " has a nesting depth of " + maxDepth + ". " +
                        "Deep nesting without complexity limits can lead to denial of service through expensive queries.",
                    severity: "medium",
                    confidence: "tentative",
                    remediation: "Implement query depth limiting and complexity analysis to prevent DoS through nested queries.",
                    url: url
                });
            }
        }

        // Check for batch queries (array of queries)
        if (req.body && req.body.charAt(0) === "[") {
            var batchQueries = safeJsonParse(req.body);
            if (batchQueries && Array.isArray(batchQueries) && batchQueries.length > 1) {
                issues.push({
                    name: "GraphQL Batch Query Detected",
                    detail: "GraphQL batch request with " + batchQueries.length + " queries at " + url + ". " +
                        "Batch queries can bypass rate limiting by executing multiple operations in one request.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Limit the number of queries allowed in batch requests. Implement per-operation rate limiting.",
                    url: url
                });
            }
        }

        // Report GraphQL endpoint detection as info
        if (issues.length === 0) {
            issues.push({
                name: "GraphQL Endpoint Detected",
                detail: "GraphQL endpoint identified at " + url + ". " +
                    "Method: " + (req.method || "unknown") + ", " +
                    "Response status: " + (resp ? resp.status : "unknown") + ".",
                severity: "info",
                confidence: "certain",
                remediation: "Review GraphQL security: disable introspection, implement query complexity limits, enforce authorization.",
                url: url
            });
        }

        if (issues.length > 0) {
            callbacks.printOutput("[GraphQL Raider] Found " + issues.length + " finding(s) at " + url);
        }
        return issues;
    }
});

callbacks.addContextMenuItem("GraphQL Introspection", "scan");
callbacks.addContextMenuItem("Test GraphQL Batching", "test-batching");
callbacks.addContextMenuItem("Discover GraphQL Mutations", "test-mutations");
callbacks.printOutput("[GraphQL Raider] Extension loaded — monitoring for GraphQL security issues");
