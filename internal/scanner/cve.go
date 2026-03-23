package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// staticCVEMap maps check names to known CVE references with CVSS scores.
// PoC URLs from the local cvedb directory are added at runtime by LookupCVEs.
var staticCVEMap = map[string][]CVERef{
	"log4shell": {
		{ID: "CVE-2021-44228", Description: "Log4j2 JNDI RCE — remote code execution via JNDI lookup in log messages", CVSS: "10.0", Severity: "critical"},
		{ID: "CVE-2021-45046", Description: "Log4j2 JNDI RCE — incomplete fix for CVE-2021-44228, non-default configs", CVSS: "9.0", Severity: "critical"},
		{ID: "CVE-2021-45105", Description: "Log4j2 DoS via infinite recursion in lookup evaluation", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2021-44832", Description: "Log4j2 RCE via JDBC Appender with attacker-controlled config", CVSS: "6.6", Severity: "medium"},
	},
	"shellshock": {
		{ID: "CVE-2014-6271", Description: "Bash Shellshock — arbitrary command execution via crafted environment variables", CVSS: "10.0", Severity: "critical"},
		{ID: "CVE-2014-7169", Description: "Bash Shellshock variant — incomplete fix for CVE-2014-6271", CVSS: "10.0", Severity: "critical"},
		{ID: "CVE-2014-7186", Description: "Bash parser out-of-bounds memory read", CVSS: "10.0", Severity: "critical"},
	},
	"deserialization": {
		{ID: "CVE-2016-4437", Description: "Apache Shiro RememberMe deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2017-9805", Description: "Apache Struts S2-052 REST plugin XStream deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2019-0232", Description: "Apache Tomcat CGI deserialization RCE on Windows", CVSS: "8.1", Severity: "high"},
		{ID: "CVE-2015-4852", Description: "Oracle WebLogic T3 protocol Java deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2017-10271", Description: "Oracle WebLogic WLS Security component XML deserialization RCE", CVSS: "9.8", Severity: "critical"},
	},
	"java-deserialization": {
		{ID: "CVE-2016-4437", Description: "Apache Shiro RememberMe cookie deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2015-4852", Description: "Oracle WebLogic T3 Java deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2017-10271", Description: "Oracle WebLogic XML deserialization RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2020-2551", Description: "Oracle WebLogic IIOP protocol deserialization RCE", CVSS: "9.8", Severity: "critical"},
	},
	"php-object-injection": {
		{ID: "CVE-2018-11235", Description: "Git PHP object injection via .gitmodules URL", CVSS: "8.8", Severity: "high"},
		{ID: "CVE-2019-11043", Description: "PHP-FPM buffer underflow RCE via Nginx fastcgi_split_path_info", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2021-21315", Description: "SysInformation PHP deserialization RCE", CVSS: "9.8", Severity: "critical"},
	},
	"xxe": {
		{ID: "CVE-2019-3799", Description: "Spring Cloud Config Server XXE and path traversal", CVSS: "6.5", Severity: "medium"},
		{ID: "CVE-2018-1271", Description: "Spring MVC XXE via crafted URI", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2014-3660", Description: "LibXML2 denial of service via recursive XML entity expansion", CVSS: "5.0", Severity: "medium"},
		{ID: "CVE-2021-39235", Description: "Apache OFBiz XXE via crafted XML request", CVSS: "7.5", Severity: "high"},
	},
	"xxe-parameter-entity": {
		{ID: "CVE-2019-3799", Description: "Spring Cloud Config XXE via parameter entity", CVSS: "6.5", Severity: "medium"},
		{ID: "CVE-2018-1271", Description: "Spring MVC XXE via DTD parameter entity", CVSS: "7.5", Severity: "high"},
	},
	"blind-xxe": {
		{ID: "CVE-2019-3799", Description: "Spring Cloud XXE — out-of-band data exfiltration", CVSS: "6.5", Severity: "medium"},
	},
	"ssrf": {
		{ID: "CVE-2021-26855", Description: "Microsoft Exchange Server SSRF leading to RCE (ProxyLogon)", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2019-9193", Description: "PostgreSQL COPY TO/FROM PROGRAM SSRF/RCE", CVSS: "8.8", Severity: "high"},
		{ID: "CVE-2021-22986", Description: "F5 BIG-IP iControl REST SSRF unauthenticated RCE", CVSS: "9.8", Severity: "critical"},
	},
	"blind-ssrf": {
		{ID: "CVE-2021-26855", Description: "Microsoft Exchange SSRF — blind variant for internal recon", CVSS: "9.8", Severity: "critical"},
	},
	"cloud-metadata": {
		{ID: "CVE-2019-9193", Description: "SSRF to cloud metadata endpoint leading to credential theft", CVSS: "8.8", Severity: "high"},
	},
	"el-injection": {
		{ID: "CVE-2017-5638", Description: "Apache Struts2 OGNL EL injection via Content-Type header (S2-045)", CVSS: "10.0", Severity: "critical"},
		{ID: "CVE-2017-9805", Description: "Apache Struts2 REST plugin XStream OGNL EL injection", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2018-11776", Description: "Apache Struts2 OGNL injection via namespace URL (S2-057)", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2019-0230", Description: "Apache Struts2 OGNL EL injection via tag attribute", CVSS: "9.8", Severity: "critical"},
	},
	"spring-el-injection": {
		{ID: "CVE-2022-22965", Description: "Spring4Shell — Spring Framework DataBinder RCE via ClassLoader manipulation", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2022-22963", Description: "Spring Cloud Function SpEL injection RCE", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2011-2730", Description: "Spring Framework EL injection in JSP via expression tags", CVSS: "9.8", Severity: "critical"},
	},
	"ssti-jinja": {
		{ID: "CVE-2019-9653", Description: "NUUO NVRsolo/NVRmini SSTI via Jinja2 template injection", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2016-10131", Description: "LibreOffice Server-Side Template Injection via macro execution", CVSS: "9.8", Severity: "critical"},
	},
	"ssti-twig": {
		{ID: "CVE-2022-23614", Description: "Twig template injection via user-supplied template strings", CVSS: "8.8", Severity: "high"},
	},
	"ssti-velocity": {
		{ID: "CVE-2020-13942", Description: "Apache Unomi Velocity SSTI RCE via OGNL/Velocity script injection", CVSS: "9.8", Severity: "critical"},
	},
	"jwt-weakness": {
		{ID: "CVE-2022-21449", Description: "Java ECDSA signature verification bypass (Psychic Signatures) — empty r/s bypass", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2018-0114", Description: "Cisco node-jose JWT algorithm confusion — none algorithm accepted", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2020-28042", Description: "PyJWT signature bypass via empty bytestring", CVSS: "5.3", Severity: "medium"},
	},
	"jwt-none-alg": {
		{ID: "CVE-2022-21449", Description: "JWT none algorithm accepted — signature validation bypassed", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2018-0114", Description: "Cisco node-jose none algorithm JWT bypass", CVSS: "7.5", Severity: "high"},
	},
	"jwt-rs256-hs256": {
		{ID: "CVE-2016-10555", Description: "RS256/HS256 algorithm confusion attack — public key used as HMAC secret", CVSS: "8.1", Severity: "high"},
	},
	"http-smuggling": {
		{ID: "CVE-2020-11985", Description: "Apache HTTP Server request smuggling via mod_proxy", CVSS: "5.8", Severity: "medium"},
		{ID: "CVE-2021-37580", Description: "Apache SkyWalking GraphQL HTTP request smuggling", CVSS: "9.8", Severity: "critical"},
	},
	"smuggling-clte": {
		{ID: "CVE-2020-11985", Description: "Apache mod_proxy CL.TE request smuggling", CVSS: "5.8", Severity: "medium"},
	},
	"smuggling-tecl": {
		{ID: "CVE-2019-18278", Description: "HAProxy TE.CL request smuggling via obfuscated Transfer-Encoding", CVSS: "7.5", Severity: "high"},
	},
	"prototype-pollution": {
		{ID: "CVE-2019-10744", Description: "Lodash prototype pollution via defaultsDeep/merge", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2020-7659", Description: "reSub prototype pollution allowing property injection", CVSS: "7.3", Severity: "high"},
		{ID: "CVE-2021-25927", Description: "JS-YAML prototype pollution via merge keys (<<)", CVSS: "9.8", Severity: "critical"},
	},
	"cors-misconfiguration": {
		{ID: "CVE-2018-1000143", Description: "CORS wildcard origin misconfiguration enabling credential theft", CVSS: "7.5", Severity: "high"},
	},
	"cors-null-origin": {
		{ID: "CVE-2018-1000143", Description: "CORS null origin reflection enabling sandboxed iframe attacks", CVSS: "7.5", Severity: "high"},
	},
	"padding-oracle": {
		{ID: "CVE-2016-2183", Description: "SWEET32 birthday attack on 3DES padding oracle", CVSS: "7.5", Severity: "high"},
		{ID: "CVE-2014-3566", Description: "POODLE — SSLv3 padding oracle attack", CVSS: "3.4", Severity: "low"},
	},
	"nginx-alias-traversal": {
		{ID: "CVE-2021-23017", Description: "Nginx resolver off-by-one heap write via crafted DNS response", CVSS: "7.7", Severity: "high"},
	},
	"tomcat-path-confusion": {
		{ID: "CVE-2019-0232", Description: "Apache Tomcat partial PUT RCE on Windows via CGI path confusion", CVSS: "8.1", Severity: "high"},
		{ID: "CVE-2018-11784", Description: "Apache Tomcat URL redirect CVE allowing .;/ path bypass", CVSS: "4.3", Severity: "medium"},
		{ID: "CVE-2022-42252", Description: "Apache Tomcat .;/ bypass to access restricted resources", CVSS: "7.5", Severity: "high"},
	},
	"s3-bucket-open": {
		{ID: "CVE-2022-25845", Description: "FastJSON S3 URL-based SSRF to enumerate open buckets", CVSS: "7.5", Severity: "high"},
	},
	"git-exposure": {
		{ID: "CVE-2020-10977", Description: "GitLab file read via git path traversal allowing .git exposure", CVSS: "8.7", Severity: "high"},
		{ID: "CVE-2021-21315", Description: "Node.js systeminformation git directory information disclosure", CVSS: "7.8", Severity: "high"},
	},
	"php-lfi-wrapper": {
		{ID: "CVE-2018-12613", Description: "phpMyAdmin LFI via crafted URL parameter with php:// wrapper", CVSS: "8.8", Severity: "high"},
		{ID: "CVE-2019-11043", Description: "PHP-FPM RCE via Nginx fastcgi misconfiguration and php:// wrapper", CVSS: "9.8", Severity: "critical"},
	},
	"traversal-linux": {
		{ID: "CVE-2021-41773", Description: "Apache HTTPD 2.4.49 path traversal and RCE via mod_cgi", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2021-42013", Description: "Apache HTTPD 2.4.49/50 path traversal bypass of CVE-2021-41773 fix", CVSS: "9.8", Severity: "critical"},
		{ID: "CVE-2020-17519", Description: "Apache Flink path traversal via REST API directory listing", CVSS: "7.5", Severity: "high"},
	},
	"cmdi-pipe": {
		{ID: "CVE-2014-6271", Description: "Shellshock-class OS command injection via HTTP headers", CVSS: "10.0", Severity: "critical"},
		{ID: "CVE-2021-41773", Description: "Apache HTTPD mod_cgi OS command injection via path traversal", CVSS: "9.8", Severity: "critical"},
	},
	"blind-cmdi": {
		{ID: "CVE-2021-41773", Description: "Apache HTTPD OS command injection (blind/OOB variant)", CVSS: "9.8", Severity: "critical"},
	},
	"xss-reflected": {
		{ID: "CVE-2021-36228", Description: "Reflected XSS in popular CMS allowing session hijacking", CVSS: "6.1", Severity: "medium"},
	},
	"websocket-hijack": {
		{ID: "CVE-2020-11060", Description: "GLPI Cross-Site WebSocket Hijacking leading to RCE", CVSS: "8.8", Severity: "high"},
	},
	"business-logic-negative": {
		{ID: "CVE-2022-23601", Description: "Magento 2 business logic flaw — negative quantity allows price reversal", CVSS: "8.8", Severity: "high"},
	},
	"env-file-exposure": {
		{ID: "CVE-2021-21315", Description: ".env file disclosure exposing database credentials and API keys", CVSS: "9.8", Severity: "critical"},
	},
}

// pocEntry is a minimal subset of the GitHub PoC JSON structure.
type pocEntry struct {
	HTMLURL     string `json:"html_url"`
	Description string `json:"description"`
	Stars       int    `json:"stargazers_count"`
}

// LookupCVEs returns CVE references for the given check name.
// If cvedbDir is non-empty, PoC URLs are loaded from the local cvedb repository.
func LookupCVEs(checkName, cvedbDir string) []CVERef {
	refs, ok := staticCVEMap[strings.ToLower(checkName)]
	if !ok {
		return nil
	}
	if cvedbDir == "" {
		return refs
	}
	enriched := make([]CVERef, len(refs))
	copy(enriched, refs)
	for i, ref := range enriched {
		pocURLs := loadPoCURLs(cvedbDir, ref.ID)
		if len(pocURLs) > 0 {
			enriched[i].PoCURLs = pocURLs
		}
	}
	return enriched
}

// loadPoCURLs reads the local cvedb PoC-in-GitHub JSON for the given CVE ID
// and returns the top-5 GitHub repo URLs sorted by star count.
func loadPoCURLs(cvedbDir, cveID string) []string {
	// Extract year from CVE-YYYY-NNNNN
	parts := strings.SplitN(cveID, "-", 3)
	if len(parts) < 2 {
		return nil
	}
	year := parts[1]
	jsonPath := filepath.Join(cvedbDir, "PoC-in-GitHub", year, cveID+".json")
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil
	}
	var entries []pocEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil
	}
	// Sort by stars descending (simple insertion sort, usually < 20 entries)
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].Stars > entries[j-1].Stars; j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	max := 5
	if len(entries) < max {
		max = len(entries)
	}
	urls := make([]string, 0, max)
	for _, e := range entries[:max] {
		if e.HTMLURL != "" {
			urls = append(urls, e.HTMLURL)
		}
	}
	return urls
}
