export namespace main {
	
	export class AppSettings {
	    proxy_addr: string;
	    proxy_port: number;
	    scan_concurrency: number;
	    scan_timeout: number;
	    passive_scan: boolean;
	    auto_fuzz: boolean;
	    oob_server_url: string;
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
	        this.auto_fuzz = source["auto_fuzz"];
	        this.oob_server_url = source["oob_server_url"];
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
	        this.context_menu_items = source["context_menu_items"] ? source["context_menu_items"].map((item: any) => ExtensionContextMenuItem.createFrom(item)) : [];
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
	    status_text: string;
	    protocol: string;
	    headers: Record<string, Array<string>>;
	    body: string;
	    duration_ms: number;
	    size: number;
	    redirect_chain?: any[];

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
	        this.redirect_chain = source["redirect_chain"];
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

export namespace proxy {
	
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
	        this.rules = source["rules"];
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
	export class IntruderConfig {
	    template: string;
	    payloads: string[];
	    payload_sets?: string[][];
	    payload_files?: string[];
	    attack_type: string;
	    concurrency: number;
	    scheme?: string;
	    processor?: PayloadProcessor;
	    processors?: PayloadProcessor[];
	    grep_matches?: GrepMatch[];
	    grep_extracts?: any[];
	    request_group?: string[];
	    recursive_grep?: RecursiveGrepConfig;
	    request_delay?: number;
	    delay_increment?: number;
	    random_jitter?: boolean;
	    timeout?: number;
	    follow_redirects?: boolean;
	    max_redirects?: number;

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
	        this.processor = source["processor"];
	        this.processors = source["processors"];
	        this.grep_matches = source["grep_matches"];
	        this.grep_extracts = source["grep_extracts"];
	        this.request_group = source["request_group"];
	        this.recursive_grep = source["recursive_grep"];
	        this.request_delay = source["request_delay"];
	        this.delay_increment = source["delay_increment"];
	        this.random_jitter = source["random_jitter"];
	        this.timeout = source["timeout"];
	        this.follow_redirects = source["follow_redirects"];
	        this.max_redirects = source["max_redirects"];
	    }
	}
	export class ByteDiffResult {
	    mode: string;
	    size1: number;
	    size2: number;
	    difference_count: number;
	    identical: boolean;
	    differences: {offset: number; byte1: string | null; byte2: string | null}[];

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
	        this.differences = source["differences"];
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

}

export namespace dom {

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
	        this.modifications = source["modifications"];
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

}

export namespace scanner {
	
	export class Finding {
	    check_name: string;
	    severity: string;
	    url: string;
	    parameter?: string;
	    payload?: string;
	    evidence?: string;
	    description: string;
	
	    static createFrom(source: any = {}) {
	        return new Finding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.check_name = source["check_name"];
	        this.severity = source["severity"];
	        this.url = source["url"];
	        this.parameter = source["parameter"];
	        this.payload = source["payload"];
	        this.evidence = source["evidence"];
	        this.description = source["description"];
	    }
	}

}

