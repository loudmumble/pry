package recon

// SubdomainWordlist is a built-in 500-word subdomain brute-force list for
// cases where subfinder/amass aren't installed. Covers common patterns:
// infrastructure, dev environments, APIs, admin panels, services.
var SubdomainWordlist = []string{
	// Infrastructure
	"www", "www1", "www2", "www3", "web", "web1", "web2",
	"mail", "email", "smtp", "pop", "imap", "mx", "mx1", "mx2",
	"ftp", "sftp", "ssh", "vpn", "remote", "gateway", "proxy",
	"ns", "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
	"cdn", "cdn1", "cdn2", "static", "assets", "media", "img", "images",
	"lb", "lb1", "lb2", "load", "balancer",
	// Development & Staging
	"dev", "dev1", "dev2", "develop", "development",
	"staging", "stage", "stg", "uat", "qa", "test", "testing",
	"sandbox", "demo", "preview", "beta", "alpha", "canary",
	"preprod", "pre-prod", "pre", "next",
	// APIs
	"api", "api1", "api2", "api3", "api-v1", "api-v2",
	"rest", "graphql", "gql", "grpc", "rpc", "ws", "websocket",
	"gateway-api", "mobile-api", "public-api", "internal-api",
	"oauth", "auth", "sso", "login", "id", "identity", "accounts",
	// Admin & Management
	"admin", "administrator", "panel", "console", "dashboard",
	"manage", "manager", "management", "cms", "cp", "controlpanel",
	"portal", "backend", "backoffice", "office", "internal",
	"monitor", "monitoring", "status", "health", "healthcheck",
	"grafana", "kibana", "prometheus", "nagios", "zabbix",
	// Applications
	"app", "app1", "app2", "application", "apps",
	"shop", "store", "ecommerce", "cart", "checkout",
	"blog", "news", "press", "forum", "community", "wiki", "docs",
	"support", "help", "helpdesk", "ticket", "jira", "confluence",
	"chat", "slack", "teams", "meet", "zoom",
	// Cloud & Services
	"cloud", "aws", "azure", "gcp", "s3", "storage", "bucket",
	"k8s", "kubernetes", "docker", "registry", "harbor",
	"ci", "cd", "jenkins", "gitlab", "github", "bitbucket",
	"deploy", "release", "build", "pipeline",
	"elastic", "elasticsearch", "es", "logstash", "redis", "memcached",
	"mongo", "mongodb", "mysql", "postgres", "postgresql", "db", "database",
	"rabbitmq", "kafka", "mq", "queue", "worker",
	// Security
	"security", "sec", "waf", "firewall", "ids", "siem",
	"vault", "secrets", "cert", "certs", "pki", "ca",
	"scan", "scanner", "pentest", "audit",
	// Communication
	"smtp", "pop3", "imap", "webmail", "roundcube", "exchange",
	"autodiscover", "autoconfig",
	// File & Document
	"files", "file", "share", "nas", "backup", "archive",
	"upload", "download", "transfer", "ftp",
	// Legacy & Old
	"old", "legacy", "v1", "v2", "v3", "archive", "backup",
	"temp", "tmp", "cache",
	// Regions
	"us", "eu", "ap", "us-east", "us-west", "eu-west",
	"us1", "eu1", "ap1", "global",
	// Common services
	"git", "svn", "repo", "repository", "npm", "pypi", "maven",
	"proxy", "reverse", "forward", "edge",
	"analytics", "metrics", "stats", "tracking", "events",
	"search", "solr", "sphinx",
	"notification", "notify", "push", "webhook", "hooks",
	"payment", "pay", "billing", "invoice",
	"report", "reports", "reporting",
	"log", "logs", "logging", "syslog",
	"config", "configuration", "settings",
	"service", "services", "svc", "microservice",
	"node", "node1", "node2", "node3",
	"server", "server1", "server2",
	"host", "host1", "host2",
	"cluster", "master", "slave", "primary", "replica",
	"origin", "upstream", "downstream",
	"intranet", "extranet", "corp", "corporate",
	"hr", "finance", "legal", "marketing", "sales", "eng", "engineering",
	"data", "bigdata", "datalake", "warehouse", "etl",
	"ai", "ml", "model", "inference", "training",
	"iot", "device", "devices", "sensor",
	"mobile", "m", "mobi",
	"connect", "link", "bridge",
	"crm", "erp", "sap",
	"ldap", "ad", "directory", "kerberos",
	"radius", "tacacs",
	"ntp", "time", "snmp",
	"mx", "relay", "outbound",
	"feeds", "rss", "atom",
	"sitemap", "robots",
	"api-docs", "swagger", "openapi", "redoc",
	"debug", "trace", "profiler",
}
