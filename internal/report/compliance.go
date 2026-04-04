package report

import (
	"sort"

	"github.com/loudmumble/pry/internal/tracker"
)

// ComplianceEntry maps a vulnerability check to compliance standards.
type ComplianceEntry struct {
	OWASP  string `json:"owasp"`
	CWE    string `json:"cwe"`
	PCIDSS string `json:"pci_dss"`
}

// complianceMap provides compliance references for known vulnerability check names.
var complianceMap = map[string]ComplianceEntry{
	// SQL Injection variants
	"sqli-error":      {OWASP: "A03:2021", CWE: "CWE-89", PCIDSS: "6.5.1"},
	"sqli-time":       {OWASP: "A03:2021", CWE: "CWE-89", PCIDSS: "6.5.1"},
	"sqli-union":      {OWASP: "A03:2021", CWE: "CWE-89", PCIDSS: "6.5.1"},
	"sqli-tamper":     {OWASP: "A03:2021", CWE: "CWE-89", PCIDSS: "6.5.1"},
	"nosql-injection": {OWASP: "A03:2021", CWE: "CWE-943", PCIDSS: "6.5.1"},
	"nosql-mongodb":   {OWASP: "A03:2021", CWE: "CWE-943", PCIDSS: "6.5.1"},
	"ldap-injection":  {OWASP: "A03:2021", CWE: "CWE-90", PCIDSS: "6.5.1"},

	// XSS variants
	"xss-reflected":    {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},
	"xss-dom-sinks":    {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},
	"xss-tag-injection": {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},
	"xss-polyglot":     {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},
	"stored-xss-probe": {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},
	"html-injection":   {OWASP: "A03:2021", CWE: "CWE-79", PCIDSS: "6.5.7"},

	// Command Injection
	"cmdi-subshell":     {OWASP: "A03:2021", CWE: "CWE-78", PCIDSS: "6.5.1"},
	"cmdi-windows":      {OWASP: "A03:2021", CWE: "CWE-78", PCIDSS: "6.5.1"},
	"cmdi-blind-timing": {OWASP: "A03:2021", CWE: "CWE-78", PCIDSS: "6.5.1"},

	// Path Traversal
	"traversal-linux":        {OWASP: "A01:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"traversal-windows":      {OWASP: "A01:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"traversal-null":         {OWASP: "A01:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"path-traversal-encoded": {OWASP: "A01:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"client-path-traversal":  {OWASP: "A01:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},

	// SSRF
	"ssrf":                {OWASP: "A10:2021", CWE: "CWE-918", PCIDSS: "6.5.9"},
	"cloud-metadata-ssrf": {OWASP: "A10:2021", CWE: "CWE-918", PCIDSS: "6.5.9"},

	// XXE
	"xxe":                  {OWASP: "A05:2021", CWE: "CWE-611", PCIDSS: "6.5.1"},
	"blind-xxe":            {OWASP: "A05:2021", CWE: "CWE-611", PCIDSS: "6.5.1"},
	"xxe-parameter-entity": {OWASP: "A05:2021", CWE: "CWE-611", PCIDSS: "6.5.1"},

	// SSTI
	"ssti-jinja":          {OWASP: "A03:2021", CWE: "CWE-94", PCIDSS: "6.5.1"},
	"ssti-twig":           {OWASP: "A03:2021", CWE: "CWE-94", PCIDSS: "6.5.1"},
	"ssti-velocity":       {OWASP: "A03:2021", CWE: "CWE-94", PCIDSS: "6.5.1"},
	"ssti-handlebars":     {OWASP: "A03:2021", CWE: "CWE-94", PCIDSS: "6.5.1"},
	"spring-el-injection": {OWASP: "A03:2021", CWE: "CWE-917", PCIDSS: "6.5.1"},

	// Open Redirect
	"redirect-param":         {OWASP: "A01:2021", CWE: "CWE-601", PCIDSS: "6.5.10"},
	"redirect-header":        {OWASP: "A01:2021", CWE: "CWE-601", PCIDSS: "6.5.10"},
	"redirect-advanced":      {OWASP: "A01:2021", CWE: "CWE-601", PCIDSS: "6.5.10"},
	"open-redirect-protocol": {OWASP: "A01:2021", CWE: "CWE-601", PCIDSS: "6.5.10"},

	// CSRF
	"csrf-missing": {OWASP: "A01:2021", CWE: "CWE-352", PCIDSS: "6.5.9"},

	// Authentication/Authorization
	"idor":                   {OWASP: "A01:2021", CWE: "CWE-639", PCIDSS: "6.5.8"},
	"bfla":                   {OWASP: "A01:2021", CWE: "CWE-285", PCIDSS: "6.5.8"},
	"username-enum-timing":   {OWASP: "A07:2021", CWE: "CWE-204", PCIDSS: "6.5.10"},
	"username-enum-response": {OWASP: "A07:2021", CWE: "CWE-204", PCIDSS: "6.5.10"},

	// JWT
	"jwt-weakness":      {OWASP: "A02:2021", CWE: "CWE-345", PCIDSS: "6.5.10"},
	"jwt-none-alg":      {OWASP: "A02:2021", CWE: "CWE-345", PCIDSS: "6.5.10"},
	"jwt-rs256-hs256":   {OWASP: "A02:2021", CWE: "CWE-327", PCIDSS: "6.5.10"},
	"jwt-kid-injection": {OWASP: "A02:2021", CWE: "CWE-345", PCIDSS: "6.5.10"},

	// OAuth
	"oauth-csrf":         {OWASP: "A07:2021", CWE: "CWE-352", PCIDSS: "6.5.10"},
	"oauth-redirect-uri": {OWASP: "A07:2021", CWE: "CWE-601", PCIDSS: "6.5.10"},

	// Security Misconfiguration
	"security-misconfig":      {OWASP: "A05:2021", CWE: "CWE-16", PCIDSS: "6.5.6"},
	"security-headers":        {OWASP: "A05:2021", CWE: "CWE-693", PCIDSS: "6.5.6"},
	"cors-misconfiguration":   {OWASP: "A05:2021", CWE: "CWE-942", PCIDSS: "6.5.6"},
	"cors-null-origin":        {OWASP: "A05:2021", CWE: "CWE-942", PCIDSS: "6.5.6"},
	"clickjacking":            {OWASP: "A05:2021", CWE: "CWE-1021", PCIDSS: "6.5.6"},
	"hsts-missing":            {OWASP: "A05:2021", CWE: "CWE-319", PCIDSS: "6.5.6"},
	"cookie-flags":            {OWASP: "A05:2021", CWE: "CWE-614", PCIDSS: "6.5.6"},
	"host-header-injection":   {OWASP: "A05:2021", CWE: "CWE-644", PCIDSS: "6.5.6"},
	"http-method-override":    {OWASP: "A05:2021", CWE: "CWE-16", PCIDSS: "6.5.6"},
	"rate-limit-missing":      {OWASP: "A05:2021", CWE: "CWE-770", PCIDSS: "6.5.6"},
	"httpoxy":                 {OWASP: "A05:2021", CWE: "CWE-16", PCIDSS: "6.5.6"},
	"sri-check":               {OWASP: "A05:2021", CWE: "CWE-353", PCIDSS: "6.5.6"},

	// Deserialization
	"deserialization":      {OWASP: "A08:2021", CWE: "CWE-502", PCIDSS: "6.5.1"},
	"java-deserialization": {OWASP: "A08:2021", CWE: "CWE-502", PCIDSS: "6.5.1"},
	"php-object-injection": {OWASP: "A08:2021", CWE: "CWE-502", PCIDSS: "6.5.1"},

	// HTTP Request Smuggling
	"smuggling-clte": {OWASP: "A05:2021", CWE: "CWE-444", PCIDSS: "6.5.6"},
	"h2cl-smuggling": {OWASP: "A05:2021", CWE: "CWE-444", PCIDSS: "6.5.6"},
	"h2te-smuggling": {OWASP: "A05:2021", CWE: "CWE-444", PCIDSS: "6.5.6"},

	// Information Disclosure
	"info-disclosure":     {OWASP: "A01:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},
	"git-exposure":        {OWASP: "A01:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},
	"env-file-exposure":   {OWASP: "A01:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},
	"backup-file-exposure": {OWASP: "A01:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},

	// File Upload
	"file-upload": {OWASP: "A04:2021", CWE: "CWE-434", PCIDSS: "6.5.1"},

	// Prototype Pollution
	"prototype-pollution": {OWASP: "A03:2021", CWE: "CWE-1321", PCIDSS: "6.5.1"},
	"mass-assignment":     {OWASP: "A04:2021", CWE: "CWE-915", PCIDSS: "6.5.1"},

	// Cache Poisoning
	"cache-poisoning":     {OWASP: "A05:2021", CWE: "CWE-444", PCIDSS: "6.5.6"},
	"web-cache-deception": {OWASP: "A05:2021", CWE: "CWE-525", PCIDSS: "6.5.6"},

	// Logging/Injection
	"log4shell":             {OWASP: "A03:2021", CWE: "CWE-917", PCIDSS: "6.5.1"},
	"esi-injection":         {OWASP: "A03:2021", CWE: "CWE-94", PCIDSS: "6.5.1"},
	"formula-injection":     {OWASP: "A03:2021", CWE: "CWE-1236", PCIDSS: "6.5.1"},
	"http-param-pollution":  {OWASP: "A03:2021", CWE: "CWE-235", PCIDSS: "6.5.1"},

	// Infrastructure
	"subdomain-takeover":    {OWASP: "A05:2021", CWE: "CWE-284", PCIDSS: "6.5.6"},
	"s3-bucket-open":        {OWASP: "A01:2021", CWE: "CWE-284", PCIDSS: "6.5.6"},
	"dns-rebinding":         {OWASP: "A10:2021", CWE: "CWE-350", PCIDSS: "6.5.6"},
	"tomcat-path-confusion": {OWASP: "A05:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"nginx-alias-traversal": {OWASP: "A05:2021", CWE: "CWE-22", PCIDSS: "6.5.8"},
	"iis-tilde":             {OWASP: "A05:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},

	// Cryptographic
	"padding-oracle":    {OWASP: "A02:2021", CWE: "CWE-347", PCIDSS: "6.5.3"},
	"type-confusion":    {OWASP: "A02:2021", CWE: "CWE-843", PCIDSS: "6.5.3"},
	"suspect-transform": {OWASP: "A02:2021", CWE: "CWE-327", PCIDSS: "6.5.3"},

	// GraphQL
	"graphql-introspection":     {OWASP: "A05:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},
	"graphql-batching":          {OWASP: "A05:2021", CWE: "CWE-770", PCIDSS: "6.5.6"},
	"graphql-depth-limit":       {OWASP: "A05:2021", CWE: "CWE-770", PCIDSS: "6.5.6"},
	"graphql-field-suggestions": {OWASP: "A05:2021", CWE: "CWE-200", PCIDSS: "6.5.6"},

	// Other
	"websocket-hijack":        {OWASP: "A07:2021", CWE: "CWE-352", PCIDSS: "6.5.9"},
	"backslash-powered":       {OWASP: "A03:2021", CWE: "CWE-74", PCIDSS: "6.5.1"},
	"php-lfi-wrapper":         {OWASP: "A03:2021", CWE: "CWE-98", PCIDSS: "6.5.1"},
	"business-logic-negative": {OWASP: "A04:2021", CWE: "CWE-840", PCIDSS: "6.5.5"},
	"html5-audit":             {OWASP: "A05:2021", CWE: "CWE-16", PCIDSS: "6.5.6"},
}

// LookupCompliance returns the compliance entry for a check name, if known.
func LookupCompliance(checkName string) (ComplianceEntry, bool) {
	entry, ok := complianceMap[checkName]
	return entry, ok
}

// ComplianceMatrixRow represents a row in the compliance matrix report section.
type ComplianceMatrixRow struct {
	CheckName string          `json:"check_name"`
	Count     int             `json:"count"`
	Severity  string          `json:"severity"`
	Entry     ComplianceEntry `json:"compliance"`
}

// BuildComplianceMatrix builds a deduplicated compliance matrix from issues.
func BuildComplianceMatrix(issues []tracker.Issue) []ComplianceMatrixRow {
	type key struct {
		checkName string
		severity  string
	}
	counts := make(map[key]int)
	for _, iss := range issues {
		if _, ok := complianceMap[iss.CheckName]; ok {
			counts[key{iss.CheckName, iss.Severity}]++
		}
	}

	var rows []ComplianceMatrixRow
	for k, count := range counts {
		rows = append(rows, ComplianceMatrixRow{
			CheckName: k.checkName,
			Count:     count,
			Severity:  k.severity,
			Entry:     complianceMap[k.checkName],
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if severityOrder(rows[i].Severity) != severityOrder(rows[j].Severity) {
			return severityOrder(rows[i].Severity) < severityOrder(rows[j].Severity)
		}
		return rows[i].CheckName < rows[j].CheckName
	})

	return rows
}
