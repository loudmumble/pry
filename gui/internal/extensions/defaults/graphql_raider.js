// GraphQL Raider — Active + Passive GraphQL analysis
// Passive: Detects GraphQL endpoints and analyzes queries/responses for security issues.
// Active: Introspection queries, batching tests, mutation discovery.

registerExtenderCallbacks({
    extensionName: "GraphQL Raider",
    extensionDescription: "Extended GraphQL security analysis including introspection, batching tests, and mutation discovery",
    extensionVersion: "2.0.0",
    extensionAuthor: "Pry"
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
    var ct = getHeader(req.headers, "Content-Type");
    if (ct && ct.indexOf("application/graphql") !== -1) return true;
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

var INTROSPECTION_QUERY = '{"query":"{ __schema { queryType { name } mutationType { name } subscriptionType { name } types { name kind description fields(includeDeprecated: true) { name description args { name description type { name kind ofType { name kind } } } type { name kind ofType { name kind ofType { name kind } } } } inputFields { name description type { name kind ofType { name kind } } } enumValues(includeDeprecated: true) { name description } } directives { name description locations args { name description type { name kind ofType { name kind } } } } } }"}';

// --- Passive scanner ---
callbacks.addScannerCheck({
    passiveAuditRequest: function(req, resp) {
        if (!req || !req.url) return [];
        if (!isGraphQLRequest(req)) return [];

        var url = req.url;
        var issues = [];

        var queryBody = safeJsonParse(req.body);
        var queryStr = "";
        if (queryBody && queryBody.query) {
            queryStr = queryBody.query;
        } else if (req.body) {
            queryStr = req.body;
        }

        var respBody = resp ? safeJsonParse(resp.body) : null;

        // Check for field suggestion leaks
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
                    detail: "GraphQL endpoint at " + url + " returns field suggestions in error messages. Suggested fields: " + suggestions.join(", ") + ". This leaks the schema structure even when introspection is disabled.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Disable field suggestion in production GraphQL configuration to prevent schema enumeration.",
                    url: url
                });
            }

            if (body.indexOf("__schema") !== -1 || body.indexOf("__type") !== -1) {
                issues.push({
                    name: "GraphQL Introspection Enabled",
                    detail: "GraphQL introspection is enabled at " + url + ". This allows attackers to enumerate the entire schema.",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Disable introspection in production.",
                    url: url
                });
            }
        }

        // Check for alias-based batching
        if (queryStr) {
            var aliasCount = 0;
            var aliasPattern = /\w+\s*:\s*\w+\s*\(/g;
            aliasPattern.lastIndex = 0;
            while (aliasPattern.exec(queryStr) !== null) {
                aliasCount++;
            }

            if (aliasCount >= 3) {
                issues.push({
                    name: "GraphQL Alias-Based Batching Detected",
                    detail: "GraphQL request at " + url + " uses " + aliasCount + " aliases. Alias-based batching can bypass per-request rate limiting.",
                    severity: "medium",
                    confidence: "firm",
                    remediation: "Implement query complexity analysis and alias limits.",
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
                        (mutFields.length > 0 ? "Mutation fields: " + mutFields.join(", ") + ". " : ""),
                    severity: "info",
                    confidence: "certain",
                    remediation: "Ensure all mutations require proper authentication and authorization.",
                    url: url
                });
            }
        }

        // Check for query complexity issues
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
                    detail: "GraphQL query at " + url + " has a nesting depth of " + maxDepth + ". Deep nesting without complexity limits can lead to DoS.",
                    severity: "medium",
                    confidence: "tentative",
                    remediation: "Implement query depth limiting and complexity analysis.",
                    url: url
                });
            }
        }

        // Check for batch queries
        if (req.body && req.body.charAt(0) === "[") {
            var batchQueries = safeJsonParse(req.body);
            if (batchQueries && Array.isArray(batchQueries) && batchQueries.length > 1) {
                issues.push({
                    name: "GraphQL Batch Query Detected",
                    detail: "GraphQL batch request with " + batchQueries.length + " queries at " + url + ".",
                    severity: "medium",
                    confidence: "certain",
                    remediation: "Limit the number of queries allowed in batch requests.",
                    url: url
                });
            }
        }

        if (issues.length === 0) {
            issues.push({
                name: "GraphQL Endpoint Detected",
                detail: "GraphQL endpoint identified at " + url + ". Method: " + (req.method || "unknown") + ".",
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

// --- Active context menu handlers ---

callbacks.addContextMenuItem("GraphQL Introspection", "introspection");
callbacks.registerContextMenuHandler("introspection", function(targetURL, requestData) {
    callbacks.printOutput("[GraphQL Raider] Sending introspection query to " + targetURL + "...");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };
    var resp = helpers.makeHttpRequest("POST", targetURL, headers, INTROSPECTION_QUERY);

    if (!resp || !resp.body) {
        callbacks.printOutput("[GraphQL Raider] No response from " + targetURL);
        return;
    }
    callbacks.printOutput("[GraphQL Raider] Introspection response: status " + resp.status + ", " + resp.body.length + " bytes");

    var parsed = safeJsonParse(resp.body);
    if (!parsed) {
        callbacks.printOutput("[GraphQL Raider] Failed to parse introspection response as JSON");
        return;
    }

    // Check if introspection was denied
    if (parsed.errors && !parsed.data) {
        var errMsg = "";
        for (var ei = 0; ei < parsed.errors.length; ei++) {
            errMsg += parsed.errors[ei].message + "; ";
        }
        callbacks.printOutput("[GraphQL Raider] Introspection DENIED: " + errMsg);
        helpers.createIssue(
            "GraphQL Introspection Disabled",
            "info",
            "Introspection query was rejected at " + targetURL + ": " + errMsg,
            targetURL
        );
        return;
    }

    if (!parsed.data || !parsed.data.__schema) {
        callbacks.printOutput("[GraphQL Raider] Unexpected introspection response format");
        return;
    }

    var schema = parsed.data.__schema;
    var types = schema.types || [];
    var queryType = schema.queryType ? schema.queryType.name : "N/A";
    var mutationType = schema.mutationType ? schema.mutationType.name : "N/A";
    var subType = schema.subscriptionType ? schema.subscriptionType.name : "N/A";

    callbacks.printOutput("[GraphQL Raider] === Introspection Results for " + targetURL + " ===");
    callbacks.printOutput("[GraphQL Raider] Query Type: " + queryType);
    callbacks.printOutput("[GraphQL Raider] Mutation Type: " + mutationType);
    callbacks.printOutput("[GraphQL Raider] Subscription Type: " + subType);
    callbacks.printOutput("[GraphQL Raider] Total Types: " + types.length);

    // List types by kind
    var objectTypes = [];
    var inputTypes = [];
    var enumTypes = [];
    var scalarTypes = [];
    for (var t = 0; t < types.length; t++) {
        var typeName = types[t].name || "";
        // Skip internal types
        if (typeName.indexOf("__") === 0) continue;

        var kind = types[t].kind || "";
        if (kind === "OBJECT") objectTypes.push(typeName);
        else if (kind === "INPUT_OBJECT") inputTypes.push(typeName);
        else if (kind === "ENUM") enumTypes.push(typeName);
        else if (kind === "SCALAR") scalarTypes.push(typeName);
    }

    if (objectTypes.length > 0) {
        callbacks.printOutput("[GraphQL Raider] Object Types (" + objectTypes.length + "): " + objectTypes.join(", "));
    }
    if (inputTypes.length > 0) {
        callbacks.printOutput("[GraphQL Raider] Input Types (" + inputTypes.length + "): " + inputTypes.join(", "));
    }
    if (enumTypes.length > 0) {
        callbacks.printOutput("[GraphQL Raider] Enum Types (" + enumTypes.length + "): " + enumTypes.join(", "));
    }

    // List query fields
    for (var qt = 0; qt < types.length; qt++) {
        if (types[qt].name === queryType && types[qt].fields) {
            var qFields = [];
            for (var qf = 0; qf < types[qt].fields.length; qf++) {
                qFields.push(types[qt].fields[qf].name);
            }
            callbacks.printOutput("[GraphQL Raider] Queries (" + qFields.length + "): " + qFields.join(", "));
        }
    }

    // List mutation fields
    if (mutationType !== "N/A") {
        for (var mt = 0; mt < types.length; mt++) {
            if (types[mt].name === mutationType && types[mt].fields) {
                var mFields = [];
                for (var mf = 0; mf < types[mt].fields.length; mf++) {
                    mFields.push(types[mt].fields[mf].name);
                }
                callbacks.printOutput("[GraphQL Raider] Mutations (" + mFields.length + "): " + mFields.join(", "));
            }
        }
    }

    callbacks.printOutput("[GraphQL Raider] === End introspection ===");

    helpers.createIssue(
        "GraphQL Introspection Enabled",
        "medium",
        "Full introspection is enabled at " + targetURL + ". Schema contains " + types.length + " types, " + objectTypes.length + " objects, " + inputTypes.length + " input types.",
        targetURL
    );
});

callbacks.addContextMenuItem("Test GraphQL Batching", "test-batching");
callbacks.registerContextMenuHandler("test-batching", function(targetURL, requestData) {
    callbacks.printOutput("[GraphQL Raider] Testing GraphQL batching at " + targetURL + "...");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };

    // Test array-based batching
    var batchPayload = JSON.stringify([
        { query: "{ __typename }" },
        { query: "{ __typename }" },
        { query: "{ __typename }" }
    ]);

    callbacks.printOutput("[GraphQL Raider] Sending array batch (3 queries)...");
    var batchResp = helpers.makeHttpRequest("POST", targetURL, headers, batchPayload);

    if (batchResp && batchResp.body) {
        var batchParsed = safeJsonParse(batchResp.body);
        if (batchParsed && Array.isArray(batchParsed) && batchParsed.length >= 3) {
            callbacks.printOutput("[GraphQL Raider] BATCH ACCEPTED: Server returned " + batchParsed.length + " responses for 3 batched queries");
            helpers.createIssue(
                "GraphQL Array Batching Enabled",
                "medium",
                "GraphQL endpoint at " + targetURL + " accepts array-based batch queries. " +
                "Sent 3 queries in one request, received " + batchParsed.length + " responses. " +
                "This can be used to bypass rate limiting.",
                targetURL
            );
        } else {
            callbacks.printOutput("[GraphQL Raider] Array batching not supported or returned unexpected format (status " + batchResp.status + ")");
        }
    } else {
        callbacks.printOutput("[GraphQL Raider] No response for batch test");
    }

    // Test alias-based batching
    var aliasPayload = JSON.stringify({
        query: "{ q1: __typename q2: __typename q3: __typename q4: __typename q5: __typename }"
    });

    callbacks.printOutput("[GraphQL Raider] Sending alias batch (5 aliases)...");
    var aliasResp = helpers.makeHttpRequest("POST", targetURL, headers, aliasPayload);

    if (aliasResp && aliasResp.body) {
        var aliasParsed = safeJsonParse(aliasResp.body);
        if (aliasParsed && aliasParsed.data) {
            var aliasKeys = Object.keys(aliasParsed.data);
            if (aliasKeys.length >= 5) {
                callbacks.printOutput("[GraphQL Raider] ALIAS BATCHING ACCEPTED: Server returned " + aliasKeys.length + " aliased results");
                helpers.createIssue(
                    "GraphQL Alias Batching Enabled",
                    "medium",
                    "GraphQL endpoint at " + targetURL + " accepts alias-based batching. " +
                    "5 aliases resolved in a single request. This can bypass per-request rate limits.",
                    targetURL
                );
            } else {
                callbacks.printOutput("[GraphQL Raider] Alias batching returned " + aliasKeys.length + " results");
            }
        } else if (aliasParsed && aliasParsed.errors) {
            callbacks.printOutput("[GraphQL Raider] Alias batching rejected with errors");
        }
    }

    callbacks.printOutput("[GraphQL Raider] === Batching test complete ===");
});

callbacks.addContextMenuItem("Discover GraphQL Mutations", "discover-mutations");
callbacks.registerContextMenuHandler("discover-mutations", function(targetURL, requestData) {
    callbacks.printOutput("[GraphQL Raider] Discovering mutations at " + targetURL + " via introspection...");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };
    var resp = helpers.makeHttpRequest("POST", targetURL, headers, INTROSPECTION_QUERY);

    if (!resp || !resp.body) {
        callbacks.printOutput("[GraphQL Raider] No response from " + targetURL);
        return;
    }

    var parsed = safeJsonParse(resp.body);
    if (!parsed || !parsed.data || !parsed.data.__schema) {
        callbacks.printOutput("[GraphQL Raider] Could not parse introspection response. Introspection may be disabled.");
        return;
    }

    var schema = parsed.data.__schema;
    var mutationType = schema.mutationType ? schema.mutationType.name : null;

    if (!mutationType) {
        callbacks.printOutput("[GraphQL Raider] No mutation type defined in schema");
        return;
    }

    var types = schema.types || [];
    var mutationFields = null;
    for (var t = 0; t < types.length; t++) {
        if (types[t].name === mutationType) {
            mutationFields = types[t].fields;
            break;
        }
    }

    if (!mutationFields || mutationFields.length === 0) {
        callbacks.printOutput("[GraphQL Raider] Mutation type found but no fields defined");
        return;
    }

    callbacks.printOutput("[GraphQL Raider] === " + mutationFields.length + " Mutations at " + targetURL + " ===");

    for (var m = 0; m < mutationFields.length; m++) {
        var mut = mutationFields[m];
        var args = [];
        if (mut.args) {
            for (var a = 0; a < mut.args.length; a++) {
                var argType = "Unknown";
                if (mut.args[a].type) {
                    argType = mut.args[a].type.name || (mut.args[a].type.ofType ? mut.args[a].type.ofType.name : "Unknown");
                }
                args.push(mut.args[a].name + ": " + argType);
            }
        }
        var returnType = "Unknown";
        if (mut.type) {
            returnType = mut.type.name || (mut.type.ofType ? mut.type.ofType.name : "Unknown");
        }
        callbacks.printOutput("[GraphQL Raider]   " + mut.name + "(" + args.join(", ") + ") -> " + returnType);
        if (mut.description) {
            callbacks.printOutput("[GraphQL Raider]     Description: " + mut.description);
        }
    }

    callbacks.printOutput("[GraphQL Raider] === End mutation discovery ===");

    // Flag dangerous mutations
    var dangerousMutations = [];
    var dangerousPatterns = [/delete/i, /remove/i, /drop/i, /reset/i, /admin/i, /role/i, /permission/i, /privilege/i];
    for (var dm = 0; dm < mutationFields.length; dm++) {
        for (var dp = 0; dp < dangerousPatterns.length; dp++) {
            if (dangerousPatterns[dp].test(mutationFields[dm].name)) {
                dangerousMutations.push(mutationFields[dm].name);
                break;
            }
        }
    }

    if (dangerousMutations.length > 0) {
        helpers.createIssue(
            "GraphQL Sensitive Mutations Discovered",
            "medium",
            "Found " + dangerousMutations.length + " potentially dangerous mutations at " + targetURL + ": " + dangerousMutations.join(", ") + ". Verify authorization controls.",
            targetURL
        );
    }
});

// --- Execute Introspection (full schema parse) ---

callbacks.addContextMenuItem("Execute Introspection (Full Schema)", "execute-introspection");
callbacks.registerContextMenuHandler("execute-introspection", function(targetURL, requestData) {
    callbacks.printOutput("\n[GraphQL Raider] === Execute Introspection — Full Schema Parse at " + targetURL + " ===");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };
    var resp = helpers.makeHttpRequest("POST", targetURL, headers, INTROSPECTION_QUERY);

    if (!resp || !resp.body) {
        callbacks.printOutput("[GraphQL Raider] No response from " + targetURL);
        return;
    }

    var parsed = safeJsonParse(resp.body);
    if (!parsed) {
        callbacks.printOutput("[GraphQL Raider] Failed to parse response as JSON (status " + resp.status + ")");
        return;
    }

    if (parsed.errors && !parsed.data) {
        var errMsgs = [];
        for (var ei = 0; ei < parsed.errors.length; ei++) {
            errMsgs.push(parsed.errors[ei].message || "unknown error");
        }
        callbacks.printOutput("[GraphQL Raider] Introspection DENIED: " + errMsgs.join("; "));
        helpers.reportFinding(
            "GraphQL Introspection Disabled",
            "info",
            "Introspection query was rejected at " + targetURL + ": " + errMsgs.join("; ") + ". The schema is not directly enumerable.",
            targetURL
        );
        return;
    }

    if (!parsed.data || !parsed.data.__schema) {
        callbacks.printOutput("[GraphQL Raider] Unexpected response format — no __schema in data");
        return;
    }

    var schema = parsed.data.__schema;
    var types = schema.types || [];
    var queryTypeName = schema.queryType ? schema.queryType.name : null;
    var mutationTypeName = schema.mutationType ? schema.mutationType.name : null;
    var subscriptionTypeName = schema.subscriptionType ? schema.subscriptionType.name : null;

    callbacks.printOutput("[GraphQL Raider] Introspection ENABLED — parsing full schema...");
    callbacks.printOutput("[GraphQL Raider] Query type: " + (queryTypeName || "none"));
    callbacks.printOutput("[GraphQL Raider] Mutation type: " + (mutationTypeName || "none"));
    callbacks.printOutput("[GraphQL Raider] Subscription type: " + (subscriptionTypeName || "none"));
    callbacks.printOutput("[GraphQL Raider] Total types: " + types.length);

    var objectTypes = [];
    var inputTypes = [];
    var enumTypes = [];
    var scalarTypes = [];
    var interfaceTypes = [];
    var unionTypes = [];

    for (var ti = 0; ti < types.length; ti++) {
        var tn = types[ti].name || "";
        if (tn.indexOf("__") === 0) continue;
        var tk = types[ti].kind || "";
        if (tk === "OBJECT") objectTypes.push(types[ti]);
        else if (tk === "INPUT_OBJECT") inputTypes.push(types[ti]);
        else if (tk === "ENUM") enumTypes.push(types[ti]);
        else if (tk === "SCALAR") scalarTypes.push(types[ti]);
        else if (tk === "INTERFACE") interfaceTypes.push(types[ti]);
        else if (tk === "UNION") unionTypes.push(types[ti]);
    }

    callbacks.printOutput("[GraphQL Raider] Objects: " + objectTypes.length + " | Inputs: " + inputTypes.length + " | Enums: " + enumTypes.length + " | Scalars: " + scalarTypes.length + " | Interfaces: " + interfaceTypes.length + " | Unions: " + unionTypes.length);

    // Print all object types with their fields
    for (var oi = 0; oi < objectTypes.length; oi++) {
        var obj = objectTypes[oi];
        var fieldNames = [];
        if (obj.fields) {
            for (var fi = 0; fi < obj.fields.length; fi++) {
                var f = obj.fields[fi];
                var fType = "Unknown";
                if (f.type) {
                    fType = f.type.name || (f.type.ofType ? f.type.ofType.name || "Unknown" : "Unknown");
                }
                fieldNames.push(f.name + ":" + fType);
            }
        }
        callbacks.printOutput("[GraphQL Raider]   [OBJECT] " + obj.name + " { " + fieldNames.join(", ") + " }");
    }

    // Print enum values
    for (var eni = 0; eni < enumTypes.length; eni++) {
        var en = enumTypes[eni];
        var vals = [];
        if (en.enumValues) {
            for (var evi = 0; evi < en.enumValues.length; evi++) {
                vals.push(en.enumValues[evi].name);
            }
        }
        callbacks.printOutput("[GraphQL Raider]   [ENUM] " + en.name + " = " + vals.join(" | "));
    }

    helpers.reportFinding(
        "GraphQL Full Schema Extracted via Introspection",
        "medium",
        "Full introspection is enabled at " + targetURL + ". Schema contains " + types.length + " types (" + objectTypes.length + " objects, " + inputTypes.length + " inputs, " + enumTypes.length + " enums, " + scalarTypes.length + " scalars). This allows complete schema enumeration by attackers.",
        targetURL
    );

    callbacks.printOutput("[GraphQL Raider] === Full introspection complete ===\n");
});

// --- Query Depth Test ---

callbacks.addContextMenuItem("Query Depth Test (10 levels)", "query-depth-test");
callbacks.registerContextMenuHandler("query-depth-test", function(targetURL, requestData) {
    callbacks.printOutput("\n[GraphQL Raider] === Query Depth Test at " + targetURL + " ===");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };

    // First do introspection to find a recursive type
    callbacks.printOutput("[GraphQL Raider] Sending introspection to discover a nestable field...");
    var introResp = helpers.makeHttpRequest("POST", targetURL, headers, INTROSPECTION_QUERY);
    var nestableField = "__typename";

    if (introResp && introResp.body) {
        var introParsed = safeJsonParse(introResp.body);
        if (introParsed && introParsed.data && introParsed.data.__schema) {
            var schemaTypes = introParsed.data.__schema.types || [];
            var qType = introParsed.data.__schema.queryType ? introParsed.data.__schema.queryType.name : null;
            if (qType) {
                for (var st = 0; st < schemaTypes.length; st++) {
                    if (schemaTypes[st].name === qType && schemaTypes[st].fields) {
                        // Find a field that returns an object type (potential recursion)
                        for (var sf = 0; sf < schemaTypes[st].fields.length; sf++) {
                            var fld = schemaTypes[st].fields[sf];
                            if (fld.type && (fld.type.kind === "OBJECT" || (fld.type.ofType && fld.type.ofType.kind === "OBJECT"))) {
                                nestableField = fld.name;
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    // Build a deeply nested query (10 levels)
    var depth = 10;
    var innerMost = "__typename";
    var deepQuery = innerMost;
    for (var d = 0; d < depth; d++) {
        deepQuery = nestableField + " { " + deepQuery + " }";
    }
    deepQuery = "{ " + deepQuery + " }";

    var payload = JSON.stringify({ query: deepQuery });
    callbacks.printOutput("[GraphQL Raider] Sending query with " + depth + " nesting levels (field: " + nestableField + ")...");

    var resp = helpers.makeHttpRequest("POST", targetURL, headers, payload);

    if (!resp || !resp.body) {
        callbacks.printOutput("[GraphQL Raider] No response — server may have timed out (good sign of depth limiting)");
        helpers.reportFinding(
            "GraphQL Server Timed Out on Deep Query",
            "medium",
            "A deeply nested GraphQL query (" + depth + " levels) sent to " + targetURL + " caused no response or timeout. The server may lack proper depth limiting, leading to resource exhaustion.",
            targetURL
        );
        return;
    }

    callbacks.printOutput("[GraphQL Raider] Response: HTTP " + resp.status + " (" + resp.body.length + " bytes)");
    var respParsed = safeJsonParse(resp.body);

    if (respParsed && respParsed.errors) {
        var errorMessages = [];
        for (var re = 0; re < respParsed.errors.length; re++) {
            errorMessages.push(respParsed.errors[re].message || "unknown");
        }
        var errText = errorMessages.join("; ");
        var hasDepthError = errText.toLowerCase().indexOf("depth") !== -1 || errText.toLowerCase().indexOf("complex") !== -1 || errText.toLowerCase().indexOf("too many") !== -1;

        if (hasDepthError) {
            callbacks.printOutput("[GraphQL Raider] GOOD: Server rejected deep query — depth limiting is in place: " + errText);
            helpers.reportFinding(
                "GraphQL Query Depth Limiting Active",
                "info",
                "The GraphQL endpoint at " + targetURL + " rejected a " + depth + "-level deep query with error: " + errText + ". Depth limiting is properly configured.",
                targetURL
            );
        } else {
            callbacks.printOutput("[GraphQL Raider] Query rejected with errors: " + errText);
        }
    } else if (respParsed && respParsed.data) {
        callbacks.printOutput("[GraphQL Raider] FINDING: Server accepted " + depth + "-level deep query without rejection!");
        helpers.reportFinding(
            "GraphQL No Query Depth Limit",
            "high",
            "The GraphQL endpoint at " + targetURL + " accepted a query with " + depth + " levels of nesting without any depth or complexity limit. An attacker can craft exponentially expensive queries to cause denial of service.",
            targetURL
        );
    }

    callbacks.printOutput("[GraphQL Raider] === Query depth test complete ===\n");
});

// --- Alias Batching DoS ---

callbacks.addContextMenuItem("Alias Batching DoS (100 aliases)", "alias-dos");
callbacks.registerContextMenuHandler("alias-dos", function(targetURL, requestData) {
    callbacks.printOutput("\n[GraphQL Raider] === Alias Batching DoS Test at " + targetURL + " ===");

    var headers = { "Content-Type": "application/json", "Accept": "application/json" };

    // Build a query with 100 aliases of the same field
    var aliasCount = 100;
    var aliasParts = [];
    for (var i = 0; i < aliasCount; i++) {
        aliasParts.push("a" + i + ": __typename");
    }
    var aliasQuery = "{ " + aliasParts.join(" ") + " }";
    var payload = JSON.stringify({ query: aliasQuery });

    callbacks.printOutput("[GraphQL Raider] Sending query with " + aliasCount + " aliases of __typename...");
    callbacks.printOutput("[GraphQL Raider] Payload size: " + payload.length + " bytes");

    var startTime = Date.now();
    var resp = helpers.makeHttpRequest("POST", targetURL, headers, payload);
    var elapsed = Date.now() - startTime;

    if (!resp || !resp.body) {
        callbacks.printOutput("[GraphQL Raider] No response — server may have crashed or timed out (" + elapsed + "ms)");
        helpers.reportFinding(
            "GraphQL Alias Batching Causes Timeout/Crash",
            "high",
            "Sending " + aliasCount + " aliases to " + targetURL + " resulted in no response after " + elapsed + "ms. The server may not limit alias count, allowing denial of service via alias batching.",
            targetURL
        );
        return;
    }

    callbacks.printOutput("[GraphQL Raider] Response: HTTP " + resp.status + " (" + resp.body.length + " bytes, " + elapsed + "ms)");
    var respParsed = safeJsonParse(resp.body);

    if (respParsed && respParsed.errors) {
        var errMsgs = [];
        for (var ei = 0; ei < respParsed.errors.length; ei++) {
            errMsgs.push(respParsed.errors[ei].message || "unknown");
        }
        var errStr = errMsgs.join("; ");
        var hasLimit = errStr.toLowerCase().indexOf("alias") !== -1 || errStr.toLowerCase().indexOf("complex") !== -1 || errStr.toLowerCase().indexOf("limit") !== -1 || errStr.toLowerCase().indexOf("too many") !== -1;

        if (hasLimit) {
            callbacks.printOutput("[GraphQL Raider] GOOD: Server rejected " + aliasCount + " aliases — limit in place: " + errStr);
            helpers.reportFinding(
                "GraphQL Alias Limit Active",
                "info",
                "The GraphQL endpoint at " + targetURL + " rejected a query with " + aliasCount + " aliases: " + errStr + ". Alias limiting is configured.",
                targetURL
            );
        } else {
            callbacks.printOutput("[GraphQL Raider] Query rejected with errors (may not be alias-specific): " + errStr);
        }
    } else if (respParsed && respParsed.data) {
        var resolvedKeys = Object.keys(respParsed.data);
        callbacks.printOutput("[GraphQL Raider] FINDING: Server resolved " + resolvedKeys.length + " aliases in " + elapsed + "ms!");

        var severity = "medium";
        if (resolvedKeys.length >= 100) {
            severity = "high";
        }
        if (elapsed > 5000) {
            severity = "high";
        }

        helpers.reportFinding(
            "GraphQL Alias Batching DoS — " + resolvedKeys.length + " Aliases Accepted",
            severity,
            "The GraphQL endpoint at " + targetURL + " accepted and resolved " + resolvedKeys.length + " aliases in a single query (" + elapsed + "ms response time). An attacker can use alias batching to amplify expensive queries, bypass rate limiting, or cause denial of service. No alias count limit is enforced.",
            targetURL
        );
    } else {
        callbacks.printOutput("[GraphQL Raider] Unexpected response format (status " + resp.status + ")");
    }

    callbacks.printOutput("[GraphQL Raider] === Alias batching DoS test complete ===\n");
});

callbacks.printOutput("[GraphQL Raider] Extension loaded — passive analysis + 6 active context menu actions");
