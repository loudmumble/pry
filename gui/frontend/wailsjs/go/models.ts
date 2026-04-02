export namespace ai {
	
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
	
	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.active_provider = source["active_provider"];
	        this.providers = this.convertValues(source["providers"], ProviderConfig, true);
	        this.system_prompt = source["system_prompt"];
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

}

export namespace crawler {
	
	export class FormField {
	    name: string;
	    type: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new FormField(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.value = source["value"];
	    }
	}
	export class FormInfo {
	    action: string;
	    method: string;
	    fields: FormField[];
	
	    static createFrom(source: any = {}) {
	        return new FormInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.action = source["action"];
	        this.method = source["method"];
	        this.fields = this.convertValues(source["fields"], FormField);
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

export namespace extensions {
	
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
	
	    static createFrom(source: any = {}) {
	        return new Extraction(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.source = source["source"];
	        this.pattern = source["pattern"];
	        this.group = source["group"];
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
	
	    static createFrom(source: any = {}) {
	        return new SessionHandler(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Macros = this.convertValues(source["Macros"], Macro);
	        this.CookieJar = source["CookieJar"];
	        this.Rules = this.convertValues(source["Rules"], SessionRule);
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
	export class GUICrawlLink {
	    From: string;
	    To: string;
	
	    static createFrom(source: any = {}) {
	        return new GUICrawlLink(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.From = source["From"];
	        this.To = source["To"];
	    }
	}
	export class GUICrawlResult {
	    URL: string;
	    StatusCode: number;
	    ContentType: string;
	    Title: string;
	    Depth: number;
	    Forms: crawler.FormInfo[];
	    Links: string[];
	    ExternalLinks: string[];
	
	    static createFrom(source: any = {}) {
	        return new GUICrawlResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.URL = source["URL"];
	        this.StatusCode = source["StatusCode"];
	        this.ContentType = source["ContentType"];
	        this.Title = source["Title"];
	        this.Depth = source["Depth"];
	        this.Forms = this.convertValues(source["Forms"], crawler.FormInfo);
	        this.Links = source["Links"];
	        this.ExternalLinks = source["ExternalLinks"];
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
	export class GUICrawlGraph {
	    Pages: GUICrawlResult[];
	    Links: GUICrawlLink[];
	    FormCount: number;
	    TotalURLs: number;
	
	    static createFrom(source: any = {}) {
	        return new GUICrawlGraph(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Pages = this.convertValues(source["Pages"], GUICrawlResult);
	        this.Links = this.convertValues(source["Links"], GUICrawlLink);
	        this.FormCount = source["FormCount"];
	        this.TotalURLs = source["TotalURLs"];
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
	export class RepeatRequest {
	    method: string;
	    url: string;
	    headers: Record<string, string>;
	    body: string;
	    timeout: number;
	
	    static createFrom(source: any = {}) {
	        return new RepeatRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.method = source["method"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	        this.timeout = source["timeout"];
	    }
	}
	export class RepeatResponse {
	    status: number;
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
	        this.tags = source["tags"];
	        this.downloads = source["downloads"];
	        this.stars = source["stars"];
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
	export class EngagementFinding {
	    type: string;
	    url: string;
	    evidence: string;
	    context?: string;
	
	    static createFrom(source: any = {}) {
	        return new EngagementFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.url = source["url"];
	        this.evidence = source["evidence"];
	        this.context = source["context"];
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
	
	    static createFrom(source: any = {}) {
	        return new IntruderConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.template = source["template"];
	        this.payloads = source["payloads"];
	        this.payload_sets = source["payload_sets"];
	        this.payload_files = source["payload_files"];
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
	    parameter?: string;
	    payload?: string;
	    evidence?: string;
	    description: string;
	    remediation?: string;
	    poc?: string;
	    exploit_steps?: string[];
	    cves?: CVERef[];
	    references?: string[];
	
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
	        this.parameter = source["parameter"];
	        this.payload = source["payload"];
	        this.evidence = source["evidence"];
	        this.description = source["description"];
	        this.remediation = source["remediation"];
	        this.poc = source["poc"];
	        this.exploit_steps = source["exploit_steps"];
	        this.cves = this.convertValues(source["cves"], CVERef);
	        this.references = source["references"];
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

}

export namespace sequencer {
	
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
	    overall_score: number;
	    overall_rating: string;
	    char_analysis: CharPosition[];
	    bit_analysis: BitPosition[];
	    fips_results: FIPSResult;
	    compression_ratio: number;
	    autocorrelation: number;
	
	    static createFrom(source: any = {}) {
	        return new AnalysisResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token_count = source["token_count"];
	        this.token_length = source["token_length"];
	        this.overall_score = source["overall_score"];
	        this.overall_rating = source["overall_rating"];
	        this.char_analysis = this.convertValues(source["char_analysis"], CharPosition);
	        this.bit_analysis = this.convertValues(source["bit_analysis"], BitPosition);
	        this.fips_results = this.convertValues(source["fips_results"], FIPSResult);
	        this.compression_ratio = source["compression_ratio"];
	        this.autocorrelation = source["autocorrelation"];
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
	
	export class AgoraConfig {
	    enabled: boolean;
	    base_url: string;
	
	    static createFrom(source: any = {}) {
	        return new AgoraConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.base_url = source["base_url"];
	    }
	}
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
	    jedi_mindtricks_url: string;
	    secret_handshake_url: string;
	    sidekick: SidekickConfig;
	    athena: AthenaConfig;
	    agora: AgoraConfig;
	
	    static createFrom(source: any = {}) {
	        return new ToolchainConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.burrow_binary = source["burrow_binary"];
	        this.burrow_api_url = source["burrow_api_url"];
	        this.jedi_mindtricks_url = source["jedi_mindtricks_url"];
	        this.secret_handshake_url = source["secret_handshake_url"];
	        this.sidekick = this.convertValues(source["sidekick"], SidekickConfig);
	        this.athena = this.convertValues(source["athena"], AthenaConfig);
	        this.agora = this.convertValues(source["agora"], AgoraConfig);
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

