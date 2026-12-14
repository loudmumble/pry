export namespace ai {
	
	export class AttackChain {
	    name: string;
	    steps: string[];
	    impact: string;
	    combined_cvss: number;
	    finding_ids: string[];
	
	    static createFrom(source: any = {}) {
	        return new AttackChain(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.steps = source["steps"];
	        this.impact = source["impact"];
	        this.combined_cvss = source["combined_cvss"];
	        this.finding_ids = source["finding_ids"];
	    }
	}
	export class ChainContext {
	    findings: scanner.Finding[];
	    host_map: Record<string, Array<string>>;
	
	    static createFrom(source: any = {}) {
	        return new ChainContext(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.findings = this.convertValues(source["findings"], scanner.Finding);
	        this.host_map = source["host_map"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ProviderConfig {
	    type: string;
	    base_url: string;
	    api_key?: string;
	    model: string;
	
	    static createFrom(source: any = {}) {
	        return new ProviderConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.base_url = source["base_url"];
	        this.api_key = source["api_key"];
	        this.model = source["model"];
	    }
	}
	export class Config {
	    active_provider: string;
	    providers: Record<string, ProviderConfig>;
	    system_prompt: string;
	    max_findings: number;
	    max_traffic: number;
	
	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.active_provider = source["active_provider"];
	        this.providers = this.convertValues(source["providers"], ProviderConfig, true);
	        this.system_prompt = source["system_prompt"];
	        this.max_findings = source["max_findings"];
	        this.max_traffic = source["max_traffic"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class EndpointInfo {
	    path: string;
	    methods: string[];
	    params: string[];
	    has_auth: boolean;
	    status_codes: number[];
	
	    static createFrom(source: any = {}) {
	        return new EndpointInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.methods = source["methods"];
	        this.params = source["params"];
	        this.has_auth = source["has_auth"];
	        this.status_codes = source["status_codes"];
	    }
	}
	export class IntelFinding {
	    type: string;
	    description: string;
	    urls: string[];
	    severity: string;
	
	    static createFrom(source: any = {}) {
	        return new IntelFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.description = source["description"];
	        this.urls = source["urls"];
	        this.severity = source["severity"];
	    }
	}
	export class Message {
	    role: string;
	    content: string;
	
	    static createFrom(source: any = {}) {
	        return new Message(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.content = source["content"];
	    }
	}
	export class NativeToolCall {
	    id: string;
	    name: string;
	    arguments: Record<string, any>;
	
	    static createFrom(source: any = {}) {
	        return new NativeToolCall(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.arguments = source["arguments"];
	    }
	}
	export class PayloadContext {
	    target_url: string;
	    parameter: string;
	    vuln_type: string;
	    waf_detected: string;
	    reflection: string;
	
	    static createFrom(source: any = {}) {
	        return new PayloadContext(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target_url = source["target_url"];
	        this.parameter = source["parameter"];
	        this.vuln_type = source["vuln_type"];
	        this.waf_detected = source["waf_detected"];
	        this.reflection = source["reflection"];
	    }
	}
	
	export class RemediationCode {
	    language: string;
	    framework: string;
	    code: string;
	    explanation: string;
	
	    static createFrom(source: any = {}) {
	        return new RemediationCode(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.language = source["language"];
	        this.framework = source["framework"];
	        this.code = source["code"];
	        this.explanation = source["explanation"];
	    }
	}
	export class RemediationContext {
	    finding: scanner.Finding;
	    detected_framework: string;
	    detected_language: string;
	
	    static createFrom(source: any = {}) {
	        return new RemediationContext(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.finding = this.convertValues(source["finding"], scanner.Finding);
	        this.detected_framework = source["detected_framework"];
	        this.detected_language = source["detected_language"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TraceSessionMeta {
	    id: string;
	    start_time: number;
	    provider: string;
	    model: string;
	    status: string;
	    step_count: number;
	    finding: string;
	
	    static createFrom(source: any = {}) {
	        return new TraceSessionMeta(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.start_time = source["start_time"];
	        this.provider = source["provider"];
	        this.model = source["model"];
	        this.status = source["status"];
	        this.step_count = source["step_count"];
	        this.finding = source["finding"];
	    }
	}
	export class TriageContext {
	    finding: scanner.Finding;
	    tech_stack: string[];
	    auth_mechanism: string;
	    related_urls: string[];
	
	    static createFrom(source: any = {}) {
	        return new TriageContext(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.finding = this.convertValues(source["finding"], scanner.Finding);
	        this.tech_stack = source["tech_stack"];
	        this.auth_mechanism = source["auth_mechanism"];
	        this.related_urls = source["related_urls"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TriageResult {
	    adjusted_severity: string;
	    confidence: number;
	    is_false_positive: boolean;
	    reasoning: string;
	
	    static createFrom(source: any = {}) {
	        return new TriageResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.adjusted_severity = source["adjusted_severity"];
	        this.confidence = source["confidence"];
	        this.is_false_positive = source["is_false_positive"];
	        this.reasoning = source["reasoning"];
	    }
	}
	export class WAFBypass {
	    payloads: string[];
	    technique: string;
	
	    static createFrom(source: any = {}) {
	        return new WAFBypass(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.payloads = source["payloads"];
	        this.technique = source["technique"];
	    }
	}
	export class WAFBypassContext {
	    target_url: string;
	    blocked_payload: string;
	    waf_product: string;
	    block_response: string;
	    vuln_type: string;
	
	    static createFrom(source: any = {}) {
	        return new WAFBypassContext(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target_url = source["target_url"];
	        this.blocked_payload = source["blocked_payload"];
	        this.waf_product = source["waf_product"];
	        this.block_response = source["block_response"];
	        this.vuln_type = source["vuln_type"];
	    }
	}

}

export namespace bounty {
	
	export class PlatformConfig {
	    enabled: boolean;
	    api_key: string;
	    username?: string;
	    email?: string;
	    default_program?: string;
	    custom_headers?: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new PlatformConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.api_key = source["api_key"];
	        this.username = source["username"];
	        this.email = source["email"];
	        this.default_program = source["default_program"];
	        this.custom_headers = source["custom_headers"];
	    }
	}
	export class Config {
	    platforms: Record<string, PlatformConfig>;
	    default_platform: string;
	    auto_submit: boolean;
	    review_before_submit: boolean;
	    min_confidence_to_submit: number;
	    min_severity_to_submit: string;
	
	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.platforms = this.convertValues(source["platforms"], PlatformConfig, true);
	        this.default_platform = source["default_platform"];
	        this.auto_submit = source["auto_submit"];
	        this.review_before_submit = source["review_before_submit"];
	        this.min_confidence_to_submit = source["min_confidence_to_submit"];
	        this.min_severity_to_submit = source["min_severity_to_submit"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace bountyagent {
	
	export class RoleConfig {
	    provider: string;
	    model: string;
	    base_url?: string;
	
	    static createFrom(source: any = {}) {
	        return new RoleConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.provider = source["provider"];
	        this.model = source["model"];
	        this.base_url = source["base_url"];
	    }
	}
	export class ModelRoles {
	    orchestrator: RoleConfig;
	    coder: RoleConfig;
	    oracle: RoleConfig;
	    security: RoleConfig;
	    critique: RoleConfig;
	
	    static createFrom(source: any = {}) {
	        return new ModelRoles(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.orchestrator = this.convertValues(source["orchestrator"], RoleConfig);
	        this.coder = this.convertValues(source["coder"], RoleConfig);
	        this.oracle = this.convertValues(source["oracle"], RoleConfig);
	        this.security = this.convertValues(source["security"], RoleConfig);
	        this.critique = this.convertValues(source["critique"], RoleConfig);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class EngagementPreset {
	    id: string;
	    name: string;
	    description: string;
	    roles: ModelRoles;
	    scan_profile: string;
	    critique: boolean;
	
	    static createFrom(source: any = {}) {
	        return new EngagementPreset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.roles = this.convertValues(source["roles"], ModelRoles);
	        this.scan_profile = source["scan_profile"];
	        this.critique = source["critique"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class ProviderEndpoint {
	    type: string;
	    base_url: string;
	    api_token?: string;
	    timeout: number;
	    max_tokens?: number;
	    enabled: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ProviderEndpoint(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.base_url = source["base_url"];
	        this.api_token = source["api_token"];
	        this.timeout = source["timeout"];
	        this.max_tokens = source["max_tokens"];
	        this.enabled = source["enabled"];
	    }
	}
	export class ProviderEndpointsConfig {
	    endpoints: Record<string, ProviderEndpoint>;
	
	    static createFrom(source: any = {}) {
	        return new ProviderEndpointsConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.endpoints = this.convertValues(source["endpoints"], ProviderEndpoint, true);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace crawler {
	
	export class JSFinding {
	    type: string;
	    severity: string;
	    url: string;
	    evidence: string;
	    description: string;
	
	    static createFrom(source: any = {}) {
	        return new JSFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.severity = source["severity"];
	        this.url = source["url"];
	        this.evidence = source["evidence"];
	        this.description = source["description"];
	    }
	}

}

export namespace dom {
	
	export class Modification {
	    rule: string;
	    type: string;
	
	    static createFrom(source: any = {}) {
	        return new Modification(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.rule = source["rule"];
	        this.type = source["type"];
	    }
	}
	export class ApplyResult {
	    html: string;
	    modifications: Modification[];
	
	    static createFrom(source: any = {}) {
	        return new ApplyResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.html = source["html"];
	        this.modifications = this.convertValues(source["modifications"], Modification);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class InjectionPoint {
	    type: string;
	    location: string;
	    parameter?: string;
	    evidence?: string;
	    confidence: string;
	
	    static createFrom(source: any = {}) {
	        return new InjectionPoint(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.location = source["location"];
	        this.parameter = source["parameter"];
	        this.evidence = source["evidence"];
	        this.confidence = source["confidence"];
	    }
	}
	
	export class Preset {
	    name: string;
	    rule_type: string;
	    action: string;
	    payload: string;
	    position?: string;
	    description: string;
	
	    static createFrom(source: any = {}) {
	        return new Preset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.rule_type = source["rule_type"];
	        this.action = source["action"];
	        this.payload = source["payload"];
	        this.position = source["position"];
	        this.description = source["description"];
	    }
	}
	export class Rule {
	    id: number;
	    name: string;
	    description?: string;
	    rule_type: string;
	    target_url_pattern?: string;
	    css_selector?: string;
	    action: string;
	    payload: string;
	    position: string;
	    enabled: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Rule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.rule_type = source["rule_type"];
	        this.target_url_pattern = source["target_url_pattern"];
	        this.css_selector = source["css_selector"];
	        this.action = source["action"];
	        this.payload = source["payload"];
	        this.position = source["position"];
	        this.enabled = source["enabled"];
	    }
	}

}

export namespace dominvader {
	
	export class Hit {
	    sink: string;
	    source: string;
	
	    static createFrom(source: any = {}) {
	        return new Hit(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sink = source["sink"];
	        this.source = source["source"];
	    }
	}

}

export namespace extensions {
	
	export class ExtensionCapabilities {
	    has_passive_scanner: boolean;
	    has_active_scanner: boolean;
	    has_context_menu_items: boolean;
	    has_request_modifier: boolean;
	    has_response_modifier: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionCapabilities(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.has_passive_scanner = source["has_passive_scanner"];
	        this.has_active_scanner = source["has_active_scanner"];
	        this.has_context_menu_items = source["has_context_menu_items"];
	        this.has_request_modifier = source["has_request_modifier"];
	        this.has_response_modifier = source["has_response_modifier"];
	    }
	}
	export class ExtensionProfile {
	    id: string;
	    name: string;
	    description: string;
	    extensions: string[];
	
	    static createFrom(source: any = {}) {
	        return new ExtensionProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.extensions = source["extensions"];
	    }
	}
	export class OutputEntry {
	    message: string;
	    level: string;
	
	    static createFrom(source: any = {}) {
	        return new OutputEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.message = source["message"];
	        this.level = source["level"];
	    }
	}

}

export namespace logger {
	
	export class LogEntry {
	    id: string;
	    // Go type: time
	    timestamp: any;
	    tool: string;
	    method: string;
	    url: string;
	    status: number;
	    length: number;
	    duration: number;
	    req_headers?: Record<string, Array<string>>;
	    resp_headers?: Record<string, Array<string>>;
	    req_body?: number[];
	    resp_body?: number[];
	
	    static createFrom(source: any = {}) {
	        return new LogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	        this.tool = source["tool"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.status = source["status"];
	        this.length = source["length"];
	        this.duration = source["duration"];
	        this.req_headers = source["req_headers"];
	        this.resp_headers = source["resp_headers"];
	        this.req_body = source["req_body"];
	        this.resp_body = source["resp_body"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LogFilter {
	    tool?: string;
	    in_scope_only?: boolean;
	    min_status?: number;
	    max_status?: number;
	    method_filter?: string;
	    url_pattern?: string;
	    mime_type?: string;
	    file_extension?: string;
	    show_only_errors?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new LogFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.tool = source["tool"];
	        this.in_scope_only = source["in_scope_only"];
	        this.min_status = source["min_status"];
	        this.max_status = source["max_status"];
	        this.method_filter = source["method_filter"];
	        this.url_pattern = source["url_pattern"];
	        this.mime_type = source["mime_type"];
	        this.file_extension = source["file_extension"];
	        this.show_only_errors = source["show_only_errors"];
	    }
	}

}

export namespace macro {
	
	export class Extraction {
	    name: string;
	    source: string;
	    pattern: string;
	    group: number;
	    apply_as?: string;
	
	    static createFrom(source: any = {}) {
	        return new Extraction(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.source = source["source"];
	        this.pattern = source["pattern"];
	        this.group = source["group"];
	        this.apply_as = source["apply_as"];
	    }
	}
	export class StepCondition {
	    type: string;
	    value: string;
	    on_false: number;
	
	    static createFrom(source: any = {}) {
	        return new StepCondition(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.value = source["value"];
	        this.on_false = source["on_false"];
	    }
	}
	export class Validation {
	    source: string;
	    pattern: string;
	    is_regex: boolean;
	    negate: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Validation(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.source = source["source"];
	        this.pattern = source["pattern"];
	        this.is_regex = source["is_regex"];
	        this.negate = source["negate"];
	    }
	}
	export class MacroStep {
	    method: string;
	    url: string;
	    headers: Record<string, string>;
	    body: string;
	    extractions: Extraction[];
	    validations: Validation[];
	    timeout: number;
	    condition?: StepCondition;
	
	    static createFrom(source: any = {}) {
	        return new MacroStep(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.method = source["method"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	        this.extractions = this.convertValues(source["extractions"], Extraction);
	        this.validations = this.convertValues(source["validations"], Validation);
	        this.timeout = source["timeout"];
	        this.condition = this.convertValues(source["condition"], StepCondition);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Macro {
	    id: string;
	    name: string;
	    description: string;
	    steps: MacroStep[];
	    variables: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new Macro(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.steps = this.convertValues(source["steps"], MacroStep);
	        this.variables = source["variables"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ValidationResult {
	    validation: Validation;
	    passed: boolean;
	    actual: string;
	
	    static createFrom(source: any = {}) {
	        return new ValidationResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.validation = this.convertValues(source["validation"], Validation);
	        this.passed = source["passed"];
	        this.actual = source["actual"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class StepResult {
	    step_index: number;
	    status_code: number;
	    headers: Record<string, Array<string>>;
	    body: string;
	    duration_ms: number;
	    extractions: Record<string, string>;
	    validations: ValidationResult[];
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new StepResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.step_index = source["step_index"];
	        this.status_code = source["status_code"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	        this.duration_ms = source["duration_ms"];
	        this.extractions = source["extractions"];
	        this.validations = this.convertValues(source["validations"], ValidationResult);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class MacroResult {
	    step_results: StepResult[];
	    variables: Record<string, string>;
	    success: boolean;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new MacroResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.step_results = this.convertValues(source["step_results"], StepResult);
	        this.variables = source["variables"];
	        this.success = source["success"];
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class SessionRule {
	    scope: string;
	    macro_id: string;
	    run_when: string;
	
	    static createFrom(source: any = {}) {
	        return new SessionRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.scope = source["scope"];
	        this.macro_id = source["macro_id"];
	        this.run_when = source["run_when"];
	    }
	}
	export class SessionHandler {
	    Macros: Macro[];
	    CookieJar: any;
	    Rules: SessionRule[];
	    RetryOn401: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SessionHandler(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Macros = this.convertValues(source["Macros"], Macro);
	        this.CookieJar = source["CookieJar"];
	        this.Rules = this.convertValues(source["Rules"], SessionRule);
	        this.RetryOn401 = source["RetryOn401"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	

}

export namespace main {
	
	export class AiModelChoices {
	    models: string[];
	    auto: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new AiModelChoices(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.models = source["models"];
	        this.auto = source["auto"];
	        this.error = source["error"];
	    }
	}
	export class ResponseFilterRule {
	    enabled: boolean;
	    statusFrom: number;
	    statusTo: number;
	    contentType: string;
	
	    static createFrom(source: any = {}) {
	        return new ResponseFilterRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.statusFrom = source["statusFrom"];
	        this.statusTo = source["statusTo"];
	        this.contentType = source["contentType"];
	    }
	}
	export class RequestFilterRule {
	    enabled: boolean;
	    method: string;
	    host: string;
	    path: string;
	    contentType: string;
	    regex: boolean;
	    extensions: string;
	    skip: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RequestFilterRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.method = source["method"];
	        this.host = source["host"];
	        this.path = source["path"];
	        this.contentType = source["contentType"];
	        this.regex = source["regex"];
	        this.extensions = source["extensions"];
	        this.skip = source["skip"];
	    }
	}
	export class AppSettings {
	    proxy_addr: string;
	    proxy_port: number;
	    scan_concurrency: number;
	    scan_timeout: number;
	    passive_scan: boolean;
	    oob_server_url: string;
	    auto_fuzz: boolean;
	    upstream_proxy: string;
	    upstream_type: string;
	    ssl_verify: boolean;
	    follow_redirects: boolean;
	    max_redirects: number;
	    cookie_jar: boolean;
	    session_tokens: string[];
	    request_timeout: number;
	    max_connections: number;
	    dns_mode: string;
	    custom_dns: string;
	    font_size: number;
	    show_timestamps: boolean;
	    auto_scroll: boolean;
	    disable_http2: boolean;
	    history_max_entries: number;
	    intruder_detail_budget_mb: number;
	    response_modifications: proxy.ResponseModifications;
	    intercept_requests: boolean;
	    intercept_responses: boolean;
	    request_filter_rules: RequestFilterRule[];
	    response_filter_rules: ResponseFilterRule[];
	    log_traffic: boolean;
	    log_path: string;
	    log_format: string;
	    max_log_size: number;
	    log_request_bodies: boolean;
	    log_response_bodies: boolean;
	    macro_execution: boolean;
	    macro_step_timeout: number;
	    macro_cookie_jar_path: string;
	    dom_auto_apply: boolean;
	    dom_default_ruleset: string;
	    tracker_db_path: string;
	    tracker_auto_open: boolean;
	    tracker_severity_filter: string;
	    crawler_max_depth: number;
	    crawler_max_pages: number;
	    crawler_concurrency: number;
	    crawler_user_agent: string;
	    crawler_respect_robots: boolean;
	    extensions_dirs: string[];
	    extensions_auto_update: boolean;
	    extensions_marketplace_url: string;
	    intruder_attack_type: string;
	    intruder_throttle: number;
	    intruder_concurrency: number;
	    report_output_dir: string;
	    report_template: string;
	    report_executive_summary: boolean;
	    findings_limit: number;
	
	    static createFrom(source: any = {}) {
	        return new AppSettings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proxy_addr = source["proxy_addr"];
	        this.proxy_port = source["proxy_port"];
	        this.scan_concurrency = source["scan_concurrency"];
	        this.scan_timeout = source["scan_timeout"];
	        this.passive_scan = source["passive_scan"];
	        this.oob_server_url = source["oob_server_url"];
	        this.auto_fuzz = source["auto_fuzz"];
	        this.upstream_proxy = source["upstream_proxy"];
	        this.upstream_type = source["upstream_type"];
	        this.ssl_verify = source["ssl_verify"];
	        this.follow_redirects = source["follow_redirects"];
	        this.max_redirects = source["max_redirects"];
	        this.cookie_jar = source["cookie_jar"];
	        this.session_tokens = source["session_tokens"];
	        this.request_timeout = source["request_timeout"];
	        this.max_connections = source["max_connections"];
	        this.dns_mode = source["dns_mode"];
	        this.custom_dns = source["custom_dns"];
	        this.font_size = source["font_size"];
	        this.show_timestamps = source["show_timestamps"];
	        this.auto_scroll = source["auto_scroll"];
	        this.disable_http2 = source["disable_http2"];
	        this.history_max_entries = source["history_max_entries"];
	        this.intruder_detail_budget_mb = source["intruder_detail_budget_mb"];
	        this.response_modifications = this.convertValues(source["response_modifications"], proxy.ResponseModifications);
	        this.intercept_requests = source["intercept_requests"];
	        this.intercept_responses = source["intercept_responses"];
	        this.request_filter_rules = this.convertValues(source["request_filter_rules"], RequestFilterRule);
	        this.response_filter_rules = this.convertValues(source["response_filter_rules"], ResponseFilterRule);
	        this.log_traffic = source["log_traffic"];
	        this.log_path = source["log_path"];
	        this.log_format = source["log_format"];
	        this.max_log_size = source["max_log_size"];
	        this.log_request_bodies = source["log_request_bodies"];
	        this.log_response_bodies = source["log_response_bodies"];
	        this.macro_execution = source["macro_execution"];
	        this.macro_step_timeout = source["macro_step_timeout"];
	        this.macro_cookie_jar_path = source["macro_cookie_jar_path"];
	        this.dom_auto_apply = source["dom_auto_apply"];
	        this.dom_default_ruleset = source["dom_default_ruleset"];
	        this.tracker_db_path = source["tracker_db_path"];
	        this.tracker_auto_open = source["tracker_auto_open"];
	        this.tracker_severity_filter = source["tracker_severity_filter"];
	        this.crawler_max_depth = source["crawler_max_depth"];
	        this.crawler_max_pages = source["crawler_max_pages"];
	        this.crawler_concurrency = source["crawler_concurrency"];
	        this.crawler_user_agent = source["crawler_user_agent"];
	        this.crawler_respect_robots = source["crawler_respect_robots"];
	        this.extensions_dirs = source["extensions_dirs"];
	        this.extensions_auto_update = source["extensions_auto_update"];
	        this.extensions_marketplace_url = source["extensions_marketplace_url"];
	        this.intruder_attack_type = source["intruder_attack_type"];
	        this.intruder_throttle = source["intruder_throttle"];
	        this.intruder_concurrency = source["intruder_concurrency"];
	        this.report_output_dir = source["report_output_dir"];
	        this.report_template = source["report_template"];
	        this.report_executive_summary = source["report_executive_summary"];
	        this.findings_limit = source["findings_limit"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AuthzHeader {
	    name: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new AuthzHeader(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.value = source["value"];
	    }
	}
	export class AuthzMatrixCell {
	    role: string;
	    status: number;
	    length: number;
	    similarity: number;
	    verdict: string;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new AuthzMatrixCell(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.status = source["status"];
	        this.length = source["length"];
	        this.similarity = source["similarity"];
	        this.verdict = source["verdict"];
	        this.detail = source["detail"];
	    }
	}
	export class AuthzRoleProfile {
	    name: string;
	    headers: AuthzHeader[];
	    anonymous: boolean;
	
	    static createFrom(source: any = {}) {
	        return new AuthzRoleProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.headers = this.convertValues(source["headers"], AuthzHeader);
	        this.anonymous = source["anonymous"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AuthzMatrixRequest {
	    run_id?: string;
	    entry_ids: string[];
	    roles: AuthzRoleProfile[];
	    strip_headers: string[];
	    timeout_ms: number;
	    concurrency: number;
	
	    static createFrom(source: any = {}) {
	        return new AuthzMatrixRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.run_id = source["run_id"];
	        this.entry_ids = source["entry_ids"];
	        this.roles = this.convertValues(source["roles"], AuthzRoleProfile);
	        this.strip_headers = source["strip_headers"];
	        this.timeout_ms = source["timeout_ms"];
	        this.concurrency = source["concurrency"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AuthzMatrixRow {
	    run_id?: string;
	    entry_id: string;
	    method: string;
	    url: string;
	    orig_status: number;
	    orig_length: number;
	    cells: AuthzMatrixCell[];
	
	    static createFrom(source: any = {}) {
	        return new AuthzMatrixRow(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.run_id = source["run_id"];
	        this.entry_id = source["entry_id"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.orig_status = source["orig_status"];
	        this.orig_length = source["orig_length"];
	        this.cells = this.convertValues(source["cells"], AuthzMatrixCell);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AuthzRequest {
	    entry_ids: string[];
	    alt_headers: AuthzHeader[];
	    session_headers: string[];
	    test_anonymous: boolean;
	    timeout_ms: number;
	
	    static createFrom(source: any = {}) {
	        return new AuthzRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.entry_ids = source["entry_ids"];
	        this.alt_headers = this.convertValues(source["alt_headers"], AuthzHeader);
	        this.session_headers = source["session_headers"];
	        this.test_anonymous = source["test_anonymous"];
	        this.timeout_ms = source["timeout_ms"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class AuthzRow {
	    entry_id: string;
	    method: string;
	    url: string;
	    orig_status: number;
	    orig_length: number;
	    alt_status: number;
	    alt_length: number;
	    anon_status: number;
	    anon_length: number;
	    verdict: string;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new AuthzRow(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.entry_id = source["entry_id"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.orig_status = source["orig_status"];
	        this.orig_length = source["orig_length"];
	        this.alt_status = source["alt_status"];
	        this.alt_length = source["alt_length"];
	        this.anon_status = source["anon_status"];
	        this.anon_length = source["anon_length"];
	        this.verdict = source["verdict"];
	        this.detail = source["detail"];
	    }
	}
	export class BCheckImportResult {
	    imported: number;
	    failed: number;
	    errors: string[];
	
	    static createFrom(source: any = {}) {
	        return new BCheckImportResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.imported = source["imported"];
	        this.failed = source["failed"];
	        this.errors = source["errors"];
	    }
	}
	export class BCheckInfo {
	    name: string;
	    author: string;
	    description: string;
	    tags: string[];
	    enabled: boolean;
	    file_path: string;
	
	    static createFrom(source: any = {}) {
	        return new BCheckInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.author = source["author"];
	        this.description = source["description"];
	        this.tags = source["tags"];
	        this.enabled = source["enabled"];
	        this.file_path = source["file_path"];
	    }
	}
	export class BountyAuthProfile {
	    name: string;
	    type: string;
	    headers: Record<string, string>;
	    token: string;
	    username: string;
	    password: string;
	
	    static createFrom(source: any = {}) {
	        return new BountyAuthProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.headers = source["headers"];
	        this.token = source["token"];
	        this.username = source["username"];
	        this.password = source["password"];
	    }
	}
	export class BountyPOC {
	    curl_command: string;
	    steps: string[];
	    impact: string;
	    remediation: string;
	    critique_verified: boolean;
	
	    static createFrom(source: any = {}) {
	        return new BountyPOC(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.curl_command = source["curl_command"];
	        this.steps = source["steps"];
	        this.impact = source["impact"];
	        this.remediation = source["remediation"];
	        this.critique_verified = source["critique_verified"];
	    }
	}
	export class BountyFinding {
	    check_name: string;
	    severity: string;
	    cvss: number;
	    confidence: string;
	    url: string;
	    parameter: string;
	    evidence: string;
	    description: string;
	    remediation: string;
	    raw_request: string;
	    raw_response: string;
	    validated: boolean;
	    validator_id: string;
	    validator_evidence: string;
	    validator_confidence: number;
	    reproduced: boolean;
	    critique_evidence: string;
	    critique_notes: string;
	    poc?: BountyPOC;
	
	    static createFrom(source: any = {}) {
	        return new BountyFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.check_name = source["check_name"];
	        this.severity = source["severity"];
	        this.cvss = source["cvss"];
	        this.confidence = source["confidence"];
	        this.url = source["url"];
	        this.parameter = source["parameter"];
	        this.evidence = source["evidence"];
	        this.description = source["description"];
	        this.remediation = source["remediation"];
	        this.raw_request = source["raw_request"];
	        this.raw_response = source["raw_response"];
	        this.validated = source["validated"];
	        this.validator_id = source["validator_id"];
	        this.validator_evidence = source["validator_evidence"];
	        this.validator_confidence = source["validator_confidence"];
	        this.reproduced = source["reproduced"];
	        this.critique_evidence = source["critique_evidence"];
	        this.critique_notes = source["critique_notes"];
	        this.poc = this.convertValues(source["poc"], BountyPOC);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BountyHuntConfig {
	    orch_provider: string;
	    orch_model: string;
	    crit_provider: string;
	    crit_model: string;
	    profile: string;
	    critique: boolean;
	    discovery: boolean;
	    auto_export: boolean;
	    export_path: string;
	    tiered_models: boolean;
	    hunt_timeout_minutes: number;
	    min_severity: string;
	    webhook_url: string;
	    provider_timeout: number;
	    max_requests: number;
	    require_approval: boolean;
	    report_unconfirmed: boolean;
	
	    static createFrom(source: any = {}) {
	        return new BountyHuntConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.orch_provider = source["orch_provider"];
	        this.orch_model = source["orch_model"];
	        this.crit_provider = source["crit_provider"];
	        this.crit_model = source["crit_model"];
	        this.profile = source["profile"];
	        this.critique = source["critique"];
	        this.discovery = source["discovery"];
	        this.auto_export = source["auto_export"];
	        this.export_path = source["export_path"];
	        this.tiered_models = source["tiered_models"];
	        this.hunt_timeout_minutes = source["hunt_timeout_minutes"];
	        this.min_severity = source["min_severity"];
	        this.webhook_url = source["webhook_url"];
	        this.provider_timeout = source["provider_timeout"];
	        this.max_requests = source["max_requests"];
	        this.require_approval = source["require_approval"];
	        this.report_unconfirmed = source["report_unconfirmed"];
	    }
	}
	export class BountyLedgerSummary {
	    total: number;
	    discovery: number;
	    by_source: Record<string, number>;
	    budget: number;
	    exhausted: boolean;
	    file: string;
	
	    static createFrom(source: any = {}) {
	        return new BountyLedgerSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.total = source["total"];
	        this.discovery = source["discovery"];
	        this.by_source = source["by_source"];
	        this.budget = source["budget"];
	        this.exhausted = source["exhausted"];
	        this.file = source["file"];
	    }
	}
	export class BountySubmissionView {
	    report_id: string;
	    url: string;
	    status: string;
	    platform: string;
	
	    static createFrom(source: any = {}) {
	        return new BountySubmissionView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.report_id = source["report_id"];
	        this.url = source["url"];
	        this.status = source["status"];
	        this.platform = source["platform"];
	    }
	}
	export class BountyReportView {
	    program_id: string;
	    title: string;
	    severity: string;
	    vuln_type: string;
	    description: string;
	    steps_to_reproduce: string[];
	    impact: string;
	    poc: string;
	    has_validator_proof: boolean;
	
	    static createFrom(source: any = {}) {
	        return new BountyReportView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.program_id = source["program_id"];
	        this.title = source["title"];
	        this.severity = source["severity"];
	        this.vuln_type = source["vuln_type"];
	        this.description = source["description"];
	        this.steps_to_reproduce = source["steps_to_reproduce"];
	        this.impact = source["impact"];
	        this.poc = source["poc"];
	        this.has_validator_proof = source["has_validator_proof"];
	    }
	}
	export class BountyHuntSummary {
	    status: string;
	    duration: string;
	    crawled_urls: number;
	    raw_findings: number;
	    validated_findings: number;
	    critiqued_findings: number;
	    reports: number;
	    submissions: number;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new BountyHuntSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.duration = source["duration"];
	        this.crawled_urls = source["crawled_urls"];
	        this.raw_findings = source["raw_findings"];
	        this.validated_findings = source["validated_findings"];
	        this.critiqued_findings = source["critiqued_findings"];
	        this.reports = source["reports"];
	        this.submissions = source["submissions"];
	        this.error = source["error"];
	    }
	}
	export class BountyHuntResult {
	    available: boolean;
	    status: string;
	    error?: string;
	    target_name: string;
	    duration: string;
	    counts: BountyHuntSummary;
	    critiqued_findings: BountyFinding[];
	    validated_findings: BountyFinding[];
	    raw_findings: BountyFinding[];
	    reports: BountyReportView[];
	    submissions: BountySubmissionView[];
	    ledger: BountyLedgerSummary;
	
	    static createFrom(source: any = {}) {
	        return new BountyHuntResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.status = source["status"];
	        this.error = source["error"];
	        this.target_name = source["target_name"];
	        this.duration = source["duration"];
	        this.counts = this.convertValues(source["counts"], BountyHuntSummary);
	        this.critiqued_findings = this.convertValues(source["critiqued_findings"], BountyFinding);
	        this.validated_findings = this.convertValues(source["validated_findings"], BountyFinding);
	        this.raw_findings = this.convertValues(source["raw_findings"], BountyFinding);
	        this.reports = this.convertValues(source["reports"], BountyReportView);
	        this.submissions = this.convertValues(source["submissions"], BountySubmissionView);
	        this.ledger = this.convertValues(source["ledger"], BountyLedgerSummary);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	
	export class BountyRoleModel {
	    role: string;
	    provider: string;
	    configured: string;
	    model: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new BountyRoleModel(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.provider = source["provider"];
	        this.configured = source["configured"];
	        this.model = source["model"];
	        this.error = source["error"];
	    }
	}
	
	export class BountyTarget {
	    id: string;
	    name: string;
	    type: string;
	    urls: string[];
	    platform: string;
	    program: string;
	    notes: string;
	    in_scope: string[];
	    out_of_scope: string[];
	    rules: string;
	    auth_profiles: BountyAuthProfile[];
	    docker_image: string;
	    source_path: string;
	
	    static createFrom(source: any = {}) {
	        return new BountyTarget(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.type = source["type"];
	        this.urls = source["urls"];
	        this.platform = source["platform"];
	        this.program = source["program"];
	        this.notes = source["notes"];
	        this.in_scope = source["in_scope"];
	        this.out_of_scope = source["out_of_scope"];
	        this.rules = source["rules"];
	        this.auth_profiles = this.convertValues(source["auth_profiles"], BountyAuthProfile);
	        this.docker_image = source["docker_image"];
	        this.source_path = source["source_path"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BountyValidationResult {
	    validated: boolean;
	    validator_id: string;
	    evidence: string;
	    confidence: number;
	    metadata?: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new BountyValidationResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.validated = source["validated"];
	        this.validator_id = source["validator_id"];
	        this.evidence = source["evidence"];
	        this.confidence = source["confidence"];
	        this.metadata = source["metadata"];
	    }
	}
	export class CollaboratorInteraction {
	    protocol: string;
	    full_id: string;
	    unique_id: string;
	    raw_request: string;
	    raw_response: string;
	    remote_address: string;
	    timestamp: string;
	
	    static createFrom(source: any = {}) {
	        return new CollaboratorInteraction(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.protocol = source["protocol"];
	        this.full_id = source["full_id"];
	        this.unique_id = source["unique_id"];
	        this.raw_request = source["raw_request"];
	        this.raw_response = source["raw_response"];
	        this.remote_address = source["remote_address"];
	        this.timestamp = source["timestamp"];
	    }
	}
	export class CollaboratorStatus {
	    registered: boolean;
	    server_url: string;
	    correlation_id: string;
	
	    static createFrom(source: any = {}) {
	        return new CollaboratorStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.registered = source["registered"];
	        this.server_url = source["server_url"];
	        this.correlation_id = source["correlation_id"];
	    }
	}
	export class DiffChunk {
	    type: string;
	    text: string;
	
	    static createFrom(source: any = {}) {
	        return new DiffChunk(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.text = source["text"];
	    }
	}
	export class DiscoveredAssets {
	    host: string;
	    endpoints: string[];
	    params: string[];
	    secrets: crawler.JSFinding[];
	
	    static createFrom(source: any = {}) {
	        return new DiscoveredAssets(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.endpoints = source["endpoints"];
	        this.params = source["params"];
	        this.secrets = this.convertValues(source["secrets"], crawler.JSFinding);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DomFetchRequest {
	    url: string;
	    method: string;
	    body: string;
	    content_type: string;
	    apply_rules: boolean;
	    from_page_url?: string;
	
	    static createFrom(source: any = {}) {
	        return new DomFetchRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.url = source["url"];
	        this.method = source["method"];
	        this.body = source["body"];
	        this.content_type = source["content_type"];
	        this.apply_rules = source["apply_rules"];
	        this.from_page_url = source["from_page_url"];
	    }
	}
	export class DomInvaderResult {
	    url: string;
	    hits: dominvader.Hit[];
	
	    static createFrom(source: any = {}) {
	        return new DomInvaderResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.url = source["url"];
	        this.hits = this.convertValues(source["hits"], dominvader.Hit);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DomPage {
	    html: string;
	    url: string;
	    status: number;
	    content_type: string;
	    asset_base: string;
	    modifications: number;
	
	    static createFrom(source: any = {}) {
	        return new DomPage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.html = source["html"];
	        this.url = source["url"];
	        this.status = source["status"];
	        this.content_type = source["content_type"];
	        this.asset_base = source["asset_base"];
	        this.modifications = source["modifications"];
	    }
	}
	export class ExtensionContextMenuItem {
	    label: string;
	    action: string;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionContextMenuItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.action = source["action"];
	    }
	}
	export class ExtensionFinding {
	    name: string;
	    detail: string;
	    severity: string;
	    confidence: string;
	    remediation: string;
	    url: string;
	    extension: string;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.detail = source["detail"];
	        this.severity = source["severity"];
	        this.confidence = source["confidence"];
	        this.remediation = source["remediation"];
	        this.url = source["url"];
	        this.extension = source["extension"];
	    }
	}
	export class ExtensionInfo {
	    id: string;
	    name: string;
	    description: string;
	    version: string;
	    author: string;
	    enabled: boolean;
	    has_errors: boolean;
	    builtin: boolean;
	    path: string;
	    context_menu_items: ExtensionContextMenuItem[];
	    has_scanner_checks: boolean;
	    has_proxy_listeners: boolean;
	    capabilities: extensions.ExtensionCapabilities;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.version = source["version"];
	        this.author = source["author"];
	        this.enabled = source["enabled"];
	        this.has_errors = source["has_errors"];
	        this.builtin = source["builtin"];
	        this.path = source["path"];
	        this.context_menu_items = this.convertValues(source["context_menu_items"], ExtensionContextMenuItem);
	        this.has_scanner_checks = source["has_scanner_checks"];
	        this.has_proxy_listeners = source["has_proxy_listeners"];
	        this.capabilities = this.convertValues(source["capabilities"], extensions.ExtensionCapabilities);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class GeneratedRepeaterItem {
	    name: string;
	    method: string;
	    url: string;
	    headers: Record<string, string>;
	    body: string;
	    raw_request: string;
	
	    static createFrom(source: any = {}) {
	        return new GeneratedRepeaterItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	        this.raw_request = source["raw_request"];
	    }
	}
	export class HistoryListEntry {
	    id: string;
	    method: string;
	    url: string;
	    host: string;
	    path: string;
	    protocol: string;
	    request_headers: Record<string, Array<string>>;
	    request_body: number[];
	    response_status: number;
	    response_headers: Record<string, Array<string>>;
	    response_body: number[];
	    duration_ms: number;
	    // Go type: time
	    timestamp: any;
	    is_intercepted: boolean;
	    was_modified: boolean;
	    highlight?: string;
	    comment?: string;
	    request_body_truncated: boolean;
	    request_body_size: number;
	    response_body_truncated: boolean;
	    response_body_size: number;
	
	    static createFrom(source: any = {}) {
	        return new HistoryListEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.host = source["host"];
	        this.path = source["path"];
	        this.protocol = source["protocol"];
	        this.request_headers = source["request_headers"];
	        this.request_body = source["request_body"];
	        this.response_status = source["response_status"];
	        this.response_headers = source["response_headers"];
	        this.response_body = source["response_body"];
	        this.duration_ms = source["duration_ms"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	        this.is_intercepted = source["is_intercepted"];
	        this.was_modified = source["was_modified"];
	        this.highlight = source["highlight"];
	        this.comment = source["comment"];
	        this.request_body_truncated = source["request_body_truncated"];
	        this.request_body_size = source["request_body_size"];
	        this.response_body_truncated = source["response_body_truncated"];
	        this.response_body_size = source["response_body_size"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class HistorySearchFilter {
	    query: string;
	    method: string;
	    host: string;
	    min_status: number;
	    max_status: number;
	    body: string;
	
	    static createFrom(source: any = {}) {
	        return new HistorySearchFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.query = source["query"];
	        this.method = source["method"];
	        this.host = source["host"];
	        this.min_status = source["min_status"];
	        this.max_status = source["max_status"];
	        this.body = source["body"];
	    }
	}
	export class ImportedFile {
	    name: string;
	    content: string;
	
	    static createFrom(source: any = {}) {
	        return new ImportedFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.content = source["content"];
	    }
	}
	export class InterceptQueueItem {
	    id: string;
	    entry?: proxy.RequestEntry;
	    // Go type: time
	    timestamp: any;
	
	    static createFrom(source: any = {}) {
	        return new InterceptQueueItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.entry = this.convertValues(source["entry"], proxy.RequestEntry);
	        this.timestamp = this.convertValues(source["timestamp"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LocalAIServer {
	    id: string;
	    label: string;
	    type: string;
	    base_url: string;
	    models: string[];
	
	    static createFrom(source: any = {}) {
	        return new LocalAIServer(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.type = source["type"];
	        this.base_url = source["base_url"];
	        this.models = source["models"];
	    }
	}
	export class PayloadFileInfo {
	    path: string;
	    line_count: number;
	    size_bytes: number;
	    preview: string[];
	
	    static createFrom(source: any = {}) {
	        return new PayloadFileInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.line_count = source["line_count"];
	        this.size_bytes = source["size_bytes"];
	        this.preview = source["preview"];
	    }
	}
	export class ProxyStatus {
	    running: boolean;
	    port: number;
	    addr: string;
	    intercept_enabled: boolean;
	    request_count: number;
	
	    static createFrom(source: any = {}) {
	        return new ProxyStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.port = source["port"];
	        this.addr = source["addr"];
	        this.intercept_enabled = source["intercept_enabled"];
	        this.request_count = source["request_count"];
	    }
	}
	export class QuickRaceRequest {
	    raw_request: string;
	    target_url: string;
	    count: number;
	    engine: string;
	
	    static createFrom(source: any = {}) {
	        return new QuickRaceRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.raw_request = source["raw_request"];
	        this.target_url = source["target_url"];
	        this.count = source["count"];
	        this.engine = source["engine"];
	    }
	}
	export class QuickRaceSummary {
	    total_sent: number;
	    engine: string;
	    status_counts: Record<number, number>;
	    unique_lengths: number;
	    duration_ms: number;
	    results: turbo.Result[];
	    possible_race: boolean;
	    possible_race_msg?: string;
	
	    static createFrom(source: any = {}) {
	        return new QuickRaceSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.total_sent = source["total_sent"];
	        this.engine = source["engine"];
	        this.status_counts = source["status_counts"];
	        this.unique_lengths = source["unique_lengths"];
	        this.duration_ms = source["duration_ms"];
	        this.results = this.convertValues(source["results"], turbo.Result);
	        this.possible_race = source["possible_race"];
	        this.possible_race_msg = source["possible_race_msg"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class RepeatRequest {
	    method: string;
	    url: string;
	    headers: Record<string, string>;
	    header_list: string[][];
	    body: string;
	    timeout: number;
	    follow_redirects: boolean;
	    same_host_redirects: boolean;
	    force_http2: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RepeatRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.method = source["method"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	        this.header_list = source["header_list"];
	        this.body = source["body"];
	        this.timeout = source["timeout"];
	        this.follow_redirects = source["follow_redirects"];
	        this.same_host_redirects = source["same_host_redirects"];
	        this.force_http2 = source["force_http2"];
	    }
	}
	export class RepeatResponse {
	    status: number;
	    status_text: string;
	    protocol: string;
	    headers: Record<string, Array<string>>;
	    body: string;
	    duration_ms: number;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new RepeatResponse(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.status_text = source["status_text"];
	        this.protocol = source["protocol"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	        this.duration_ms = source["duration_ms"];
	        this.size = source["size"];
	    }
	}
	
	
	export class ResponseInterceptQueueItem {
	    id: string;
	    entry?: proxy.RequestEntry;
	    // Go type: time
	    timestamp: any;
	
	    static createFrom(source: any = {}) {
	        return new ResponseInterceptQueueItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.entry = this.convertValues(source["entry"], proxy.RequestEntry);
	        this.timestamp = this.convertValues(source["timestamp"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ScanConfig {
	    concurrency: number;
	    timeout_sec: number;
	    follow_redirect: boolean;
	    max_redirects: number;
	    user_agent: string;
	    custom_headers: Record<string, string>;
	    rate_limit: number;
	    verify_tls: boolean;
	    enabled_categories?: string[];
	    extensions_enabled?: boolean;
	    profile?: string;
	
	    static createFrom(source: any = {}) {
	        return new ScanConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.concurrency = source["concurrency"];
	        this.timeout_sec = source["timeout_sec"];
	        this.follow_redirect = source["follow_redirect"];
	        this.max_redirects = source["max_redirects"];
	        this.user_agent = source["user_agent"];
	        this.custom_headers = source["custom_headers"];
	        this.rate_limit = source["rate_limit"];
	        this.verify_tls = source["verify_tls"];
	        this.enabled_categories = source["enabled_categories"];
	        this.extensions_enabled = source["extensions_enabled"];
	        this.profile = source["profile"];
	    }
	}
	export class SessionHandlingConfig {
	    enabled: boolean;
	    retry_on_401: boolean;
	    rules: macro.SessionRule[];
	
	    static createFrom(source: any = {}) {
	        return new SessionHandlingConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.retry_on_401 = source["retry_on_401"];
	        this.rules = this.convertValues(source["rules"], macro.SessionRule);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SessionMacroInfo {
	    id: string;
	    name: string;
	    steps: number;
	
	    static createFrom(source: any = {}) {
	        return new SessionMacroInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.steps = source["steps"];
	    }
	}
	export class SmartDecodeResult {
	    detected: string;
	    decoded: string;
	
	    static createFrom(source: any = {}) {
	        return new SmartDecodeResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.detected = source["detected"];
	        this.decoded = source["decoded"];
	    }
	}
	export class SysReptorConfig {
	    enabled: boolean;
	    base_url: string;
	    api_token: string;
	    project_id: string;
	
	    static createFrom(source: any = {}) {
	        return new SysReptorConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.base_url = source["base_url"];
	        this.api_token = source["api_token"];
	        this.project_id = source["project_id"];
	    }
	}
	export class TrafficIntelligenceSummary {
	    api_map: Record<string, Array<ai.EndpointInfo>>;
	    findings: ai.IntelFinding[];
	    analyzed: number;
	
	    static createFrom(source: any = {}) {
	        return new TrafficIntelligenceSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.api_map = this.convertValues(source["api_map"], Array<ai.EndpointInfo>, true);
	        this.findings = this.convertValues(source["findings"], ai.IntelFinding);
	        this.analyzed = source["analyzed"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TriageSuggestion {
	    id: string;
	    entry_id: string;
	    url: string;
	    method: string;
	    category: string;
	    title: string;
	    detail: string;
	    action_tool: string;
	    severity: string;
	
	    static createFrom(source: any = {}) {
	        return new TriageSuggestion(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.entry_id = source["entry_id"];
	        this.url = source["url"];
	        this.method = source["method"];
	        this.category = source["category"];
	        this.title = source["title"];
	        this.detail = source["detail"];
	        this.action_tool = source["action_tool"];
	        this.severity = source["severity"];
	    }
	}
	export class TurboAttackRequest {
	    script: string;
	    raw_request: string;
	    target_url: string;
	    engine: string;
	    concurrency: number;
	    payloads: string;
	
	    static createFrom(source: any = {}) {
	        return new TurboAttackRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.script = source["script"];
	        this.raw_request = source["raw_request"];
	        this.target_url = source["target_url"];
	        this.engine = source["engine"];
	        this.concurrency = source["concurrency"];
	        this.payloads = source["payloads"];
	    }
	}

}

export namespace marketplace {
	
	export class MarketplaceItem {
	    id: string;
	    name: string;
	    description: string;
	    author: string;
	    version: string;
	    url: string;
	    sha256?: string;
	    tags: string[];
	    downloads: number;
	    stars: number;
	
	    static createFrom(source: any = {}) {
	        return new MarketplaceItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.author = source["author"];
	        this.version = source["version"];
	        this.url = source["url"];
	        this.sha256 = source["sha256"];
	        this.tags = source["tags"];
	        this.downloads = source["downloads"];
	        this.stars = source["stars"];
	    }
	}

}

export namespace notebook {
	
	export class Note {
	    id: string;
	    title: string;
	    content: string;
	    tags: string[];
	    finding_ref?: string;
	    request_ref?: string;
	    // Go type: time
	    created_at: any;
	    // Go type: time
	    updated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new Note(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.content = source["content"];
	        this.tags = source["tags"];
	        this.finding_ref = source["finding_ref"];
	        this.request_ref = source["request_ref"];
	        this.created_at = this.convertValues(source["created_at"], null);
	        this.updated_at = this.convertValues(source["updated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace project {
	
	export class ProjectInfo {
	    name: string;
	    path: string;
	    // Go type: time
	    created: any;
	    // Go type: time
	    modified: any;
	    history_count: number;
	    finding_count: number;
	    scope_count: number;
	    rule_count: number;
	
	    static createFrom(source: any = {}) {
	        return new ProjectInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.created = this.convertValues(source["created"], null);
	        this.modified = this.convertValues(source["modified"], null);
	        this.history_count = source["history_count"];
	        this.finding_count = source["finding_count"];
	        this.scope_count = source["scope_count"];
	        this.rule_count = source["rule_count"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace proxy {
	
	export class ByteDiff {
	    offset: number;
	    byte1?: string;
	    byte2?: string;
	
	    static createFrom(source: any = {}) {
	        return new ByteDiff(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.byte1 = source["byte1"];
	        this.byte2 = source["byte2"];
	    }
	}
	export class ByteDiffResult {
	    mode: string;
	    size1: number;
	    size2: number;
	    difference_count: number;
	    identical: boolean;
	    differences: ByteDiff[];
	
	    static createFrom(source: any = {}) {
	        return new ByteDiffResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.size1 = source["size1"];
	        this.size2 = source["size2"];
	        this.difference_count = source["difference_count"];
	        this.identical = source["identical"];
	        this.differences = this.convertValues(source["differences"], ByteDiff);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ClientCertRule {
	    host_pattern: string;
	    cert_pem: string;
	    key_pem: string;
	
	    static createFrom(source: any = {}) {
	        return new ClientCertRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host_pattern = source["host_pattern"];
	        this.cert_pem = source["cert_pem"];
	        this.key_pem = source["key_pem"];
	    }
	}
	export class GrepExtract {
	    name: string;
	    pattern: string;
	    group: number;
	    use_offsets: boolean;
	    start_offset: number;
	    end_offset: number;
	
	    static createFrom(source: any = {}) {
	        return new GrepExtract(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.pattern = source["pattern"];
	        this.group = source["group"];
	        this.use_offsets = source["use_offsets"];
	        this.start_offset = source["start_offset"];
	        this.end_offset = source["end_offset"];
	    }
	}
	export class GrepMatch {
	    pattern: string;
	    is_regex: boolean;
	
	    static createFrom(source: any = {}) {
	        return new GrepMatch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pattern = source["pattern"];
	        this.is_regex = source["is_regex"];
	    }
	}
	export class HostOverride {
	    host: string;
	    target: string;
	
	    static createFrom(source: any = {}) {
	        return new HostOverride(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.target = source["target"];
	    }
	}
	export class RecursiveGrepConfig {
	    pattern: string;
	    initial_value: string;
	    max_requests: number;
	    group: number;
	
	    static createFrom(source: any = {}) {
	        return new RecursiveGrepConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pattern = source["pattern"];
	        this.initial_value = source["initial_value"];
	        this.max_requests = source["max_requests"];
	        this.group = source["group"];
	    }
	}
	export class ProcessingRule {
	    type: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new ProcessingRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.value = source["value"];
	    }
	}
	export class PayloadProcessor {
	    rules: ProcessingRule[];
	
	    static createFrom(source: any = {}) {
	        return new PayloadProcessor(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.rules = this.convertValues(source["rules"], ProcessingRule);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class IntruderConfig {
	    template: string;
	    payloads: string[];
	    payload_sets?: string[][];
	    payload_files?: string[];
	    payload_file_sets?: number[];
	    attack_type: string;
	    concurrency: number;
	    scheme?: string;
	    target_host?: string;
	    processor?: PayloadProcessor;
	    processors?: PayloadProcessor[];
	    grep_matches?: GrepMatch[];
	    grep_extracts?: GrepExtract[];
	    request_group?: string[];
	    recursive_grep?: RecursiveGrepConfig;
	    request_delay: number;
	    delay_increment: number;
	    random_jitter: boolean;
	    timeout: number;
	    follow_redirects: boolean;
	    max_redirects: number;
	    custom_headers?: Record<string, string>;
	    verify_tls?: boolean;
	    raw_mode?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new IntruderConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.template = source["template"];
	        this.payloads = source["payloads"];
	        this.payload_sets = source["payload_sets"];
	        this.payload_files = source["payload_files"];
	        this.payload_file_sets = source["payload_file_sets"];
	        this.attack_type = source["attack_type"];
	        this.concurrency = source["concurrency"];
	        this.scheme = source["scheme"];
	        this.target_host = source["target_host"];
	        this.processor = this.convertValues(source["processor"], PayloadProcessor);
	        this.processors = this.convertValues(source["processors"], PayloadProcessor);
	        this.grep_matches = this.convertValues(source["grep_matches"], GrepMatch);
	        this.grep_extracts = this.convertValues(source["grep_extracts"], GrepExtract);
	        this.request_group = source["request_group"];
	        this.recursive_grep = this.convertValues(source["recursive_grep"], RecursiveGrepConfig);
	        this.request_delay = source["request_delay"];
	        this.delay_increment = source["delay_increment"];
	        this.random_jitter = source["random_jitter"];
	        this.timeout = source["timeout"];
	        this.follow_redirects = source["follow_redirects"];
	        this.max_redirects = source["max_redirects"];
	        this.custom_headers = source["custom_headers"];
	        this.verify_tls = source["verify_tls"];
	        this.raw_mode = source["raw_mode"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class IntruderPosition {
	    FullMatch: string;
	    Name: string;
	    Index: number;
	
	    static createFrom(source: any = {}) {
	        return new IntruderPosition(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.FullMatch = source["FullMatch"];
	        this.Name = source["Name"];
	        this.Index = source["Index"];
	    }
	}
	export class IntruderResult {
	    id: number;
	    payload: string;
	    status: number;
	    length: number;
	    duration_ms: number;
	    error?: string;
	    request?: string;
	    response?: string;
	    grep_matches?: Record<string, boolean>;
	    extracts?: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new IntruderResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.payload = source["payload"];
	        this.status = source["status"];
	        this.length = source["length"];
	        this.duration_ms = source["duration_ms"];
	        this.error = source["error"];
	        this.request = source["request"];
	        this.response = source["response"];
	        this.grep_matches = source["grep_matches"];
	        this.extracts = source["extracts"];
	    }
	}
	export class MatchReplaceRule {
	    id: string;
	    name: string;
	    target: string;
	    match: string;
	    replace: string;
	    is_regex: boolean;
	    enabled: boolean;
	    comment?: string;
	    header_name?: string;
	    in_scope_only?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new MatchReplaceRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.target = source["target"];
	        this.match = source["match"];
	        this.replace = source["replace"];
	        this.is_regex = source["is_regex"];
	        this.enabled = source["enabled"];
	        this.comment = source["comment"];
	        this.header_name = source["header_name"];
	        this.in_scope_only = source["in_scope_only"];
	    }
	}
	
	
	
	export class RequestEntry {
	    id: string;
	    method: string;
	    url: string;
	    host: string;
	    path: string;
	    protocol: string;
	    request_headers: Record<string, Array<string>>;
	    request_body: number[];
	    response_status: number;
	    response_headers: Record<string, Array<string>>;
	    response_body: number[];
	    duration_ms: number;
	    // Go type: time
	    timestamp: any;
	    is_intercepted: boolean;
	    was_modified: boolean;
	    highlight?: string;
	    comment?: string;
	
	    static createFrom(source: any = {}) {
	        return new RequestEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.host = source["host"];
	        this.path = source["path"];
	        this.protocol = source["protocol"];
	        this.request_headers = source["request_headers"];
	        this.request_body = source["request_body"];
	        this.response_status = source["response_status"];
	        this.response_headers = source["response_headers"];
	        this.response_body = source["response_body"];
	        this.duration_ms = source["duration_ms"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	        this.is_intercepted = source["is_intercepted"];
	        this.was_modified = source["was_modified"];
	        this.highlight = source["highlight"];
	        this.comment = source["comment"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ResponseModifications {
	    unhide_hidden_fields: boolean;
	    highlight_unhidden_fields: boolean;
	    enable_disabled_fields: boolean;
	    remove_maxlength: boolean;
	    remove_form_validation: boolean;
	    remove_all_javascript: boolean;
	    remove_object_tags: boolean;
	    convert_https_to_http: boolean;
	    remove_secure_cookie_flag: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ResponseModifications(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.unhide_hidden_fields = source["unhide_hidden_fields"];
	        this.highlight_unhidden_fields = source["highlight_unhidden_fields"];
	        this.enable_disabled_fields = source["enable_disabled_fields"];
	        this.remove_maxlength = source["remove_maxlength"];
	        this.remove_form_validation = source["remove_form_validation"];
	        this.remove_all_javascript = source["remove_all_javascript"];
	        this.remove_object_tags = source["remove_object_tags"];
	        this.convert_https_to_http = source["convert_https_to_http"];
	        this.remove_secure_cookie_flag = source["remove_secure_cookie_flag"];
	    }
	}
	export class WSFrame {
	    id: string;
	    direction: string;
	    opcode: number;
	    opcode_str: string;
	    payload: number[];
	    // Go type: time
	    timestamp: any;
	    url: string;
	    dropped: boolean;
	
	    static createFrom(source: any = {}) {
	        return new WSFrame(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.direction = source["direction"];
	        this.opcode = source["opcode"];
	        this.opcode_str = source["opcode_str"];
	        this.payload = source["payload"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	        this.url = source["url"];
	        this.dropped = source["dropped"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class WSIntruderConfig {
	    target_url: string;
	    message_template: number[];
	    payloads: string[];
	    marker: string;
	    headers?: Record<string, string>;
	    read_timeout?: number;
	    reuse_connection?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new WSIntruderConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target_url = source["target_url"];
	        this.message_template = source["message_template"];
	        this.payloads = source["payloads"];
	        this.marker = source["marker"];
	        this.headers = source["headers"];
	        this.read_timeout = source["read_timeout"];
	        this.reuse_connection = source["reuse_connection"];
	    }
	}

}

export namespace scanner {
	
	export class CVERef {
	    id: string;
	    description?: string;
	    cvss?: string;
	    severity?: string;
	    poc_urls?: string[];
	
	    static createFrom(source: any = {}) {
	        return new CVERef(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.description = source["description"];
	        this.cvss = source["cvss"];
	        this.severity = source["severity"];
	        this.poc_urls = source["poc_urls"];
	    }
	}
	export class Finding {
	    check_name: string;
	    severity: string;
	    cvss?: number;
	    confidence?: string;
	    url: string;
	    host?: string;
	    path?: string;
	    parameter?: string;
	    payload?: string;
	    evidence?: string;
	    raw_request?: string;
	    raw_response?: string;
	    description: string;
	    remediation?: string;
	    poc?: string;
	    exploit_steps?: string[];
	    cves?: CVERef[];
	    references?: string[];
	    verified?: boolean;
	    verification_note?: string;
	    verified_at?: string;
	
	    static createFrom(source: any = {}) {
	        return new Finding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.check_name = source["check_name"];
	        this.severity = source["severity"];
	        this.cvss = source["cvss"];
	        this.confidence = source["confidence"];
	        this.url = source["url"];
	        this.host = source["host"];
	        this.path = source["path"];
	        this.parameter = source["parameter"];
	        this.payload = source["payload"];
	        this.evidence = source["evidence"];
	        this.raw_request = source["raw_request"];
	        this.raw_response = source["raw_response"];
	        this.description = source["description"];
	        this.remediation = source["remediation"];
	        this.poc = source["poc"];
	        this.exploit_steps = source["exploit_steps"];
	        this.cves = this.convertValues(source["cves"], CVERef);
	        this.references = source["references"];
	        this.verified = source["verified"];
	        this.verification_note = source["verification_note"];
	        this.verified_at = source["verified_at"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ScanProfile {
	    Name: string;
	    Description: string;
	    Checks: string[];
	    Concurrency: number;
	    Timeout: number;
	
	    static createFrom(source: any = {}) {
	        return new ScanProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Name = source["Name"];
	        this.Description = source["Description"];
	        this.Checks = source["Checks"];
	        this.Concurrency = source["Concurrency"];
	        this.Timeout = source["Timeout"];
	    }
	}
	export class VerifyResult {
	    verified: boolean;
	    status_code: number;
	    evidence_found: boolean;
	    raw_request: string;
	    raw_response: string;
	    note: string;
	    verified_at: string;
	
	    static createFrom(source: any = {}) {
	        return new VerifyResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.verified = source["verified"];
	        this.status_code = source["status_code"];
	        this.evidence_found = source["evidence_found"];
	        this.raw_request = source["raw_request"];
	        this.raw_response = source["raw_response"];
	        this.note = source["note"];
	        this.verified_at = source["verified_at"];
	    }
	}

}

export namespace sequencer {
	
	export class PredictabilityResult {
	    pattern: string;
	    confidence: number;
	    next_tokens: string[];
	    explanation: string;
	
	    static createFrom(source: any = {}) {
	        return new PredictabilityResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pattern = source["pattern"];
	        this.confidence = source["confidence"];
	        this.next_tokens = source["next_tokens"];
	        this.explanation = source["explanation"];
	    }
	}
	export class MonteCarloResult {
	    name: string;
	    points: number;
	    pi_estimate: number;
	    error_pct: number;
	    tolerance: number;
	    passed: boolean;
	    details: string;
	
	    static createFrom(source: any = {}) {
	        return new MonteCarloResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.points = source["points"];
	        this.pi_estimate = source["pi_estimate"];
	        this.error_pct = source["error_pct"];
	        this.tolerance = source["tolerance"];
	        this.passed = source["passed"];
	        this.details = source["details"];
	    }
	}
	export class FIPSTestResult {
	    name: string;
	    passed: boolean;
	    value: number;
	    min: number;
	    max: number;
	    details: string;
	
	    static createFrom(source: any = {}) {
	        return new FIPSTestResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.passed = source["passed"];
	        this.value = source["value"];
	        this.min = source["min"];
	        this.max = source["max"];
	        this.details = source["details"];
	    }
	}
	export class FIPSResult {
	    monobit_test: FIPSTestResult;
	    poker_test: FIPSTestResult;
	    runs_test: FIPSTestResult;
	    long_runs_test: FIPSTestResult;
	    all_passed: boolean;
	
	    static createFrom(source: any = {}) {
	        return new FIPSResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.monobit_test = this.convertValues(source["monobit_test"], FIPSTestResult);
	        this.poker_test = this.convertValues(source["poker_test"], FIPSTestResult);
	        this.runs_test = this.convertValues(source["runs_test"], FIPSTestResult);
	        this.long_runs_test = this.convertValues(source["long_runs_test"], FIPSTestResult);
	        this.all_passed = source["all_passed"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BitPosition {
	    position: number;
	    zero_count: number;
	    one_count: number;
	    bias: number;
	
	    static createFrom(source: any = {}) {
	        return new BitPosition(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.position = source["position"];
	        this.zero_count = source["zero_count"];
	        this.one_count = source["one_count"];
	        this.bias = source["bias"];
	    }
	}
	export class CharPosition {
	    position: number;
	    entropy: number;
	    max_bits: number;
	    char_count: Record<string, number>;
	
	    static createFrom(source: any = {}) {
	        return new CharPosition(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.position = source["position"];
	        this.entropy = source["entropy"];
	        this.max_bits = source["max_bits"];
	        this.char_count = source["char_count"];
	    }
	}
	export class AnalysisResult {
	    token_count: number;
	    token_length: number;
	    padded_tokens?: number;
	    overall_score: number;
	    overall_rating: string;
	    char_analysis: CharPosition[];
	    bit_analysis: BitPosition[];
	    fips_results: FIPSResult;
	    compression_ratio: number;
	    autocorrelation: number;
	    monte_carlo: MonteCarloResult;
	    effective_entropy_bits: number;
	    unique_tokens: number;
	    predictability?: PredictabilityResult;
	    verdict?: string;
	
	    static createFrom(source: any = {}) {
	        return new AnalysisResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token_count = source["token_count"];
	        this.token_length = source["token_length"];
	        this.padded_tokens = source["padded_tokens"];
	        this.overall_score = source["overall_score"];
	        this.overall_rating = source["overall_rating"];
	        this.char_analysis = this.convertValues(source["char_analysis"], CharPosition);
	        this.bit_analysis = this.convertValues(source["bit_analysis"], BitPosition);
	        this.fips_results = this.convertValues(source["fips_results"], FIPSResult);
	        this.compression_ratio = source["compression_ratio"];
	        this.autocorrelation = source["autocorrelation"];
	        this.monte_carlo = this.convertValues(source["monte_carlo"], MonteCarloResult);
	        this.effective_entropy_bits = source["effective_entropy_bits"];
	        this.unique_tokens = source["unique_tokens"];
	        this.predictability = this.convertValues(source["predictability"], PredictabilityResult);
	        this.verdict = source["verdict"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	
	

}

export namespace toolchain {
	
	export class AthenaConfig {
	    enabled: boolean;
	    base_url: string;
	
	    static createFrom(source: any = {}) {
	        return new AthenaConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.base_url = source["base_url"];
	    }
	}
	export class MarshaldConfig {
	    enabled: boolean;
	    base_url: string;
	
	    static createFrom(source: any = {}) {
	        return new MarshaldConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.base_url = source["base_url"];
	    }
	}
	export class SidekickConfig {
	    enabled: boolean;
	    base_url: string;
	    engagement_id: string;
	
	    static createFrom(source: any = {}) {
	        return new SidekickConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.base_url = source["base_url"];
	        this.engagement_id = source["engagement_id"];
	    }
	}
	export class ToolchainConfig {
	    burrow_binary: string;
	    burrow_api_url: string;
	    wraith_url: string;
	    scry_url: string;
	    sidekick: SidekickConfig;
	    athena: AthenaConfig;
	    marshald: MarshaldConfig;
	
	    static createFrom(source: any = {}) {
	        return new ToolchainConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.burrow_binary = source["burrow_binary"];
	        this.burrow_api_url = source["burrow_api_url"];
	        this.wraith_url = source["wraith_url"];
	        this.scry_url = source["scry_url"];
	        this.sidekick = this.convertValues(source["sidekick"], SidekickConfig);
	        this.athena = this.convertValues(source["athena"], AthenaConfig);
	        this.marshald = this.convertValues(source["marshald"], MarshaldConfig);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace tracker {
	
	export class AuditLogEntry {
	    id: number;
	    issue_id: string;
	    // Go type: time
	    timestamp: any;
	    action: string;
	    old_value?: string;
	    new_value?: string;
	
	    static createFrom(source: any = {}) {
	        return new AuditLogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.issue_id = source["issue_id"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	        this.action = source["action"];
	        this.old_value = source["old_value"];
	        this.new_value = source["new_value"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DefectDojoConfig {
	    base_url: string;
	    api_key: string;
	    product_id: number;
	    engagement_id: number;
	    test_type: string;
	
	    static createFrom(source: any = {}) {
	        return new DefectDojoConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"];
	        this.api_key = source["api_key"];
	        this.product_id = source["product_id"];
	        this.engagement_id = source["engagement_id"];
	        this.test_type = source["test_type"];
	    }
	}
	export class FaradayConfig {
	    base_url: string;
	    api_key: string;
	    workspace: string;
	
	    static createFrom(source: any = {}) {
	        return new FaradayConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"];
	        this.api_key = source["api_key"];
	        this.workspace = source["workspace"];
	    }
	}
	export class GitLabConfig {
	    base_url: string;
	    project_id: number;
	    token: string;
	
	    static createFrom(source: any = {}) {
	        return new GitLabConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"];
	        this.project_id = source["project_id"];
	        this.token = source["token"];
	    }
	}
	export class Issue {
	    id: string;
	    check_name: string;
	    severity: string;
	    confidence: string;
	    url: string;
	    parameter?: string;
	    payload?: string;
	    evidence?: string;
	    description: string;
	    cvss?: number;
	    remediation?: string;
	    poc?: string;
	    exploit_steps?: string;
	    cves?: string;
	    references?: string;
	    status: string;
	    notes?: string;
	    tags?: string[];
	    // Go type: time
	    created_at: any;
	    // Go type: time
	    updated_at: any;
	    request_id?: string;
	
	    static createFrom(source: any = {}) {
	        return new Issue(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.check_name = source["check_name"];
	        this.severity = source["severity"];
	        this.confidence = source["confidence"];
	        this.url = source["url"];
	        this.parameter = source["parameter"];
	        this.payload = source["payload"];
	        this.evidence = source["evidence"];
	        this.description = source["description"];
	        this.cvss = source["cvss"];
	        this.remediation = source["remediation"];
	        this.poc = source["poc"];
	        this.exploit_steps = source["exploit_steps"];
	        this.cves = source["cves"];
	        this.references = source["references"];
	        this.status = source["status"];
	        this.notes = source["notes"];
	        this.tags = source["tags"];
	        this.created_at = this.convertValues(source["created_at"], null);
	        this.updated_at = this.convertValues(source["updated_at"], null);
	        this.request_id = source["request_id"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class IssueFilter {
	    status?: string;
	    severity?: string;
	    confidence?: string;
	    check_name?: string;
	    url_pattern?: string;
	    tag?: string;
	
	    static createFrom(source: any = {}) {
	        return new IssueFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.severity = source["severity"];
	        this.confidence = source["confidence"];
	        this.check_name = source["check_name"];
	        this.url_pattern = source["url_pattern"];
	        this.tag = source["tag"];
	    }
	}
	export class JiraConfig {
	    base_url: string;
	    project: string;
	    token: string;
	    username: string;
	
	    static createFrom(source: any = {}) {
	        return new JiraConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"];
	        this.project = source["project"];
	        this.token = source["token"];
	        this.username = source["username"];
	    }
	}
	export class PlexTracConfig {
	    base_url: string;
	    api_key: string;
	    client_id: number;
	    report_id: number;
	
	    static createFrom(source: any = {}) {
	        return new PlexTracConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"];
	        this.api_key = source["api_key"];
	        this.client_id = source["client_id"];
	        this.report_id = source["report_id"];
	    }
	}

}

export namespace turbo {
	
	export class Result {
	    id: number;
	    status: number;
	    length: number;
	    duration: number;
	    payload: string;
	    interesting: boolean;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.status = source["status"];
	        this.length = source["length"];
	        this.duration = source["duration"];
	        this.payload = source["payload"];
	        this.interesting = source["interesting"];
	        this.error = source["error"];
	    }
	}

}

export namespace wordlists {
	
	export class WordlistInfo {
	    name: string;
	    category: string;
	    count: number;
	    description: string;
	
	    static createFrom(source: any = {}) {
	        return new WordlistInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.category = source["category"];
	        this.count = source["count"];
	        this.description = source["description"];
	    }
	}

}

