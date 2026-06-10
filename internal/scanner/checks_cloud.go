package scanner

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// doGetWithHeaders performs a GET request with custom headers and returns the
// body, response, and error. Used by cloud checks that need specific metadata
// headers (e.g., Metadata-Flavor: Google, Metadata: true).
func doGetWithHeaders(client *http.Client, targetURL string, headers map[string]string) (string, *http.Response, error) {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return "", nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp, err
}

// checkAWSIMDSv1 checks if the AWS Instance Metadata Service v1 endpoint is
// accessible without a token, which allows credential theft from the instance.
func (s *Scanner) checkAWSIMDSv1(target string, client *http.Client) []Finding {
	metaURL := "http://169.254.169.254/latest/meta-data/"
	body, resp, err := doGet(client, metaURL)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	// Real IMDS returns newline-separated metadata keys like ami-id, hostname, etc.
	if !strings.Contains(body, "ami-id") && !strings.Contains(body, "hostname") &&
		!strings.Contains(body, "instance-id") && !strings.Contains(body, "local-ipv4") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "aws-imds-v1-accessible",
		Severity:    SeverityCritical,
		CVSS:        9.8,
		Confidence:  ConfidenceHigh,
		URL:         metaURL,
		Evidence:    truncate(body, 400),
		Description: "AWS IMDSv1 accessible without token: instance metadata including IAM credentials can be retrieved by any process or SSRF without authentication",
		Remediation: "Enforce IMDSv2 by setting HttpTokens=required on the instance. IMDSv2 requires a session token obtained via PUT request.",
		PoC:         fmt.Sprintf("curl -s '%s'", metaURL),
		ExploitSteps: []string{
			"1. Retrieve metadata listing: curl http://169.254.169.254/latest/meta-data/",
			"2. Get IAM role name: curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
			"3. Get temporary credentials: curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<ROLE>",
			"4. Use credentials: export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...",
		},
		References: []string{"https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"},
	})}
}

// checkAWSIMDSv2Fallback checks if the IMDSv2 token endpoint is accessible.
// If a PUT to the token endpoint returns a token, IMDSv2 is reachable and the
// instance may still be vulnerable if IMDSv1 is not disabled.
func (s *Scanner) checkAWSIMDSv2Fallback(target string, client *http.Client) []Finding {
	tokenURL := "http://169.254.169.254/latest/api/token"
	req, err := http.NewRequest("PUT", tokenURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	resp, err := client.Do(req)
	if err != nil || resp == nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	token := strings.TrimSpace(string(body))
	if resp.StatusCode != 200 || len(token) < 10 {
		return nil
	}
	// Verify the token works by fetching metadata with it
	verifyURL := "http://169.254.169.254/latest/meta-data/"
	verifyBody, verifyResp, err := doGetWithHeaders(client, verifyURL, map[string]string{
		"X-aws-ec2-metadata-token": token,
	})
	if err != nil || verifyResp == nil || verifyResp.StatusCode != 200 {
		return nil
	}
	if !strings.Contains(verifyBody, "ami-id") && !strings.Contains(verifyBody, "hostname") {
		return nil
	}
	return []Finding{withRaw(verifyResp, verifyBody, Finding{
		CheckName:   "aws-imds-v2-fallback",
		Severity:    SeverityHigh,
		CVSS:        7.5,
		Confidence:  ConfidenceHigh,
		URL:         tokenURL,
		Evidence:    fmt.Sprintf("IMDSv2 token obtained (%d chars), metadata accessible", len(token)),
		Description: "AWS IMDSv2 token endpoint accessible: an attacker with SSRF can obtain a session token and retrieve instance metadata including IAM credentials",
		Remediation: "Restrict IMDS access using iptables or security groups. Set HttpPutResponseHopLimit=1 to prevent SSRF from containers.",
		PoC:         fmt.Sprintf("TOKEN=$(curl -s -X PUT '%s' -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600') && curl -s -H \"X-aws-ec2-metadata-token: $TOKEN\" http://169.254.169.254/latest/meta-data/", tokenURL),
		References:  []string{"https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html"},
	})}
}

// checkAzureMetadata checks if the Azure Instance Metadata Service endpoint is
// accessible with the required Metadata:true header.
func (s *Scanner) checkAzureMetadata(target string, client *http.Client) []Finding {
	metaURL := "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
	body, resp, err := doGetWithHeaders(client, metaURL, map[string]string{
		"Metadata": "true",
	})
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	if !strings.Contains(body, "compute") && !strings.Contains(body, "vmId") &&
		!strings.Contains(body, "subscriptionId") && !strings.Contains(body, "resourceGroupName") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "azure-metadata-endpoint",
		Severity:    SeverityCritical,
		CVSS:        9.8,
		Confidence:  ConfidenceHigh,
		URL:         metaURL,
		Evidence:    truncate(body, 400),
		Description: "Azure Instance Metadata Service accessible: VM identity, subscription info, and managed identity tokens can be retrieved",
		Remediation: "Restrict access to IMDS using network security rules. Use managed identity with least-privilege roles.",
		PoC:         fmt.Sprintf("curl -s -H 'Metadata: true' '%s'", metaURL),
		ExploitSteps: []string{
			"1. Get instance metadata: curl -H 'Metadata: true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'",
			"2. Get access token: curl -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'",
			"3. Use token to query Azure Resource Manager API",
		},
		References: []string{"https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service"},
	})}
}

// checkGCPMetadata checks if the GCP metadata server is accessible with the
// required Metadata-Flavor:Google header.
func (s *Scanner) checkGCPMetadata(target string, client *http.Client) []Finding {
	metaURL := "http://metadata.google.internal/computeMetadata/v1/"
	body, resp, err := doGetWithHeaders(client, metaURL, map[string]string{
		"Metadata-Flavor": "Google",
	})
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	if !strings.Contains(body, "project") && !strings.Contains(body, "instance") &&
		!strings.Contains(body, "attributes") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "gcp-metadata-endpoint",
		Severity:    SeverityCritical,
		CVSS:        9.8,
		Confidence:  ConfidenceHigh,
		URL:         metaURL,
		Evidence:    truncate(body, 400),
		Description: "GCP metadata endpoint accessible: project info, service account tokens, and instance attributes can be retrieved",
		Remediation: "Use GKE Workload Identity instead of node service accounts. Restrict metadata server access with firewall rules.",
		PoC:         fmt.Sprintf("curl -s -H 'Metadata-Flavor: Google' '%s'", metaURL),
		ExploitSteps: []string{
			"1. List metadata: curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/",
			"2. Get service account token: curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
			"3. Use token to access GCP APIs: curl -H 'Authorization: Bearer <TOKEN>' https://www.googleapis.com/compute/v1/projects/<PROJECT>/zones/<ZONE>/instances",
		},
		References: []string{"https://cloud.google.com/compute/docs/metadata/overview"},
	})}
}

// checkK8sAPIExposed checks for common Kubernetes API paths that may be exposed
// on the target host.
func (s *Scanner) checkK8sAPIExposed(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	k8sPaths := []struct {
		path    string
		markers []string // body markers that confirm a real K8s API
	}{
		{"/api", []string{"versions", "apiVersion"}},
		{"/api/v1", []string{"kind", "resourceVersion", "namespaces", "pods"}},
		{"/apis", []string{"apiVersion", "groups"}},
		{"/healthz", []string{"ok"}},
		{"/version", []string{"gitVersion", "major", "minor"}},
	}

	var findings []Finding
	for _, p := range k8sPaths {
		testURL := base + p.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		matched := false
		for _, marker := range p.markers {
			if strings.Contains(body, marker) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		findings = append(findings, withRaw(resp, body, Finding{
			CheckName:   "k8s-api-exposed",
			Severity:    SeverityCritical,
			CVSS:        9.8,
			Confidence:  ConfidenceHigh,
			URL:         testURL,
			Evidence:    truncate(body, 400),
			Description: fmt.Sprintf("Kubernetes API exposed at %s: unauthenticated access to cluster API allows pod enumeration, secret extraction, and cluster compromise", p.path),
			Remediation: "Restrict Kubernetes API server access to authorized networks. Enable RBAC and require authentication for all API endpoints.",
			PoC:         fmt.Sprintf("curl -sk '%s'", testURL),
			References:  []string{"https://kubernetes.io/docs/concepts/security/api-server-authentication/"},
		}))
		// Return on first confirmed path to avoid excessive noise
		return findings
	}
	return nil
}

// checkDockerAPIExposed checks if the Docker daemon API is exposed on the
// default unencrypted port 2375.
func (s *Scanner) checkDockerAPIExposed(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	host := u.Hostname()

	endpoints := []struct {
		path    string
		markers []string
	}{
		{"/version", []string{"ApiVersion", "Os", "Arch", "KernelVersion"}},
		{"/containers/json", []string{"Id", "Names", "Image", "State"}},
	}

	for _, port := range []string{"2375", "2376"} {
		base := fmt.Sprintf("http://%s:%s", host, port)
		for _, ep := range endpoints {
			testURL := base + ep.path
			body, resp, err := doGet(client, testURL)
			if err != nil || resp == nil || resp.StatusCode != 200 {
				continue
			}
			matched := false
			for _, marker := range ep.markers {
				if strings.Contains(body, marker) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "docker-api-exposed",
				Severity:    SeverityCritical,
				CVSS:        9.8,
				Confidence:  ConfidenceHigh,
				URL:         testURL,
				Evidence:    truncate(body, 400),
				Description: fmt.Sprintf("Docker daemon API exposed on port %s: unauthenticated access allows container creation, host filesystem mount, and full host compromise", port),
				Remediation: "Disable TCP socket for Docker daemon. Use TLS client certificates if remote access is required. Restrict with firewall rules.",
				PoC:         fmt.Sprintf("curl -s '%s'", testURL),
				ExploitSteps: []string{
					"1. Confirm API access: curl http://" + host + ":" + port + "/version",
					"2. List containers: curl http://" + host + ":" + port + "/containers/json",
					"3. Create privileged container with host root mount: docker -H tcp://" + host + ":" + port + " run -v /:/mnt --privileged -it alpine sh",
				},
				References: []string{"https://docs.docker.com/engine/security/protect-access/"},
			})}
		}
	}
	return nil
}

// checkFirebaseMisconfigured checks if a Firebase Realtime Database is publicly
// readable by requesting the root .json endpoint.
func (s *Scanner) checkFirebaseMisconfigured(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	testURL := base + "/.json"
	body, resp, err := doGet(client, testURL)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	// A misconfigured Firebase returns JSON data. null means empty but accessible.
	// An access-denied response returns {"error":"Permission denied"} with 401/403.
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || strings.Contains(body, "Permission denied") || strings.Contains(body, "not found") {
		return nil
	}
	// Must look like JSON (starts with { or [ or is "null")
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") && trimmed != "null" {
		return nil
	}
	severity := SeverityHigh
	if trimmed == "null" {
		severity = SeverityMedium
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "firebase-misconfigured",
		Severity:    severity,
		CVSS:        7.5,
		Confidence:  ConfidenceMedium,
		URL:         testURL,
		Evidence:    truncate(body, 400),
		Description: "Firebase Realtime Database publicly readable: database contents can be downloaded without authentication via the REST API",
		Remediation: "Configure Firebase Security Rules to require authentication. Set read/write rules to false for unauthenticated users.",
		PoC:         fmt.Sprintf("curl -s '%s'", testURL),
		References:  []string{"https://firebase.google.com/docs/database/security"},
	})}
}

// checkAWSS3BucketPublic checks if an S3 bucket allows public listing by trying
// the virtual-hosted-style URL.
func (s *Scanner) checkAWSS3BucketPublic(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	host := u.Hostname()

	// Try to detect S3 bucket name from the hostname
	var bucket string
	if strings.HasSuffix(host, ".s3.amazonaws.com") {
		bucket = strings.TrimSuffix(host, ".s3.amazonaws.com")
	} else if strings.Contains(host, ".s3-") && strings.HasSuffix(host, ".amazonaws.com") {
		// regional: bucket.s3-us-east-1.amazonaws.com
		bucket = strings.Split(host, ".s3-")[0]
	} else {
		// Use the hostname as a potential bucket name
		bucket = strings.Split(host, ".")[0]
	}
	if bucket == "" {
		return nil
	}

	testURL := fmt.Sprintf("https://%s.s3.amazonaws.com/", bucket)
	body, resp, err := doGet(client, testURL)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	// Public listing returns XML with ListBucketResult
	if !strings.Contains(body, "ListBucketResult") && !strings.Contains(body, "<Contents>") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "aws-s3-bucket-public",
		Severity:    SeverityHigh,
		CVSS:        7.5,
		Confidence:  ConfidenceHigh,
		URL:         testURL,
		Evidence:    truncate(body, 400),
		Description: fmt.Sprintf("AWS S3 bucket '%s' allows public listing: bucket contents are enumerable without authentication", bucket),
		Remediation: "Enable S3 Block Public Access at the account level. Review bucket policies and ACLs. Use S3 Access Analyzer to audit public access.",
		PoC:         fmt.Sprintf("aws s3 ls s3://%s/ --no-sign-request", bucket),
		References:  []string{"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"},
	})}
}

// checkAzureStoragePublic checks if an Azure Blob Storage container allows
// public listing.
func (s *Scanner) checkAzureStoragePublic(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	host := u.Hostname()

	// Azure Blob Storage URLs: <account>.blob.core.windows.net
	if !strings.HasSuffix(host, ".blob.core.windows.net") {
		return nil
	}
	account := strings.TrimSuffix(host, ".blob.core.windows.net")
	if account == "" {
		return nil
	}

	// Try listing the root container or known container names from the URL path
	container := strings.Trim(u.Path, "/")
	if container == "" {
		container = "$root"
	}
	// Take the first path segment as container name
	if parts := strings.SplitN(container, "/", 2); len(parts) > 0 {
		container = parts[0]
	}

	testURL := fmt.Sprintf("https://%s.blob.core.windows.net/%s?restype=container&comp=list", account, container)
	body, resp, err := doGet(client, testURL)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	if !strings.Contains(body, "EnumerationResults") && !strings.Contains(body, "<Blobs>") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "azure-storage-public",
		Severity:    SeverityHigh,
		CVSS:        7.5,
		Confidence:  ConfidenceHigh,
		URL:         testURL,
		Evidence:    truncate(body, 400),
		Description: fmt.Sprintf("Azure Blob Storage container '%s' in account '%s' allows public listing", container, account),
		Remediation: "Set container access level to Private. Use Shared Access Signatures (SAS) for controlled access. Enable Storage Account firewall rules.",
		PoC:         fmt.Sprintf("curl -s '%s'", testURL),
		References:  []string{"https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent"},
	})}
}

// checkGCPBucketPublic checks if a GCP Cloud Storage bucket allows public listing.
func (s *Scanner) checkGCPBucketPublic(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	host := u.Hostname()

	var bucket string
	if strings.HasSuffix(host, ".storage.googleapis.com") {
		bucket = strings.TrimSuffix(host, ".storage.googleapis.com")
	} else if host == "storage.googleapis.com" {
		// Path-style: storage.googleapis.com/<bucket>/
		parts := strings.SplitN(strings.Trim(u.Path, "/"), "/", 2)
		if len(parts) > 0 && parts[0] != "" {
			bucket = parts[0]
		}
	} else {
		bucket = strings.Split(host, ".")[0]
	}
	if bucket == "" {
		return nil
	}

	testURL := fmt.Sprintf("https://storage.googleapis.com/%s/", bucket)
	body, resp, err := doGet(client, testURL)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	if !strings.Contains(body, "ListBucketResult") && !strings.Contains(body, "<Contents>") {
		return nil
	}
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "gcp-bucket-public",
		Severity:    SeverityHigh,
		CVSS:        7.5,
		Confidence:  ConfidenceHigh,
		URL:         testURL,
		Evidence:    truncate(body, 400),
		Description: fmt.Sprintf("GCP Cloud Storage bucket '%s' allows public listing: bucket contents are enumerable without authentication", bucket),
		Remediation: "Remove allUsers and allAuthenticatedUsers from bucket IAM policy. Use uniform bucket-level access with specific IAM bindings.",
		PoC:         fmt.Sprintf("gsutil ls gs://%s/", bucket),
		References:  []string{"https://cloud.google.com/storage/docs/access-control/making-data-public"},
	})}
}

// checkExposedEnvVars checks common paths that may expose environment variables
// or application configuration.
func (s *Scanner) checkExposedEnvVars(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	envPaths := []struct {
		path    string
		markers []string
	}{
		{"/.env", []string{"DB_", "SECRET", "KEY", "PASSWORD", "TOKEN", "API_"}},
		{"/env", []string{"PATH=", "HOME=", "DB_", "SECRET", "NODE_ENV"}},
		{"/config", []string{"database", "password", "secret", "apiKey", "token"}},
		{"/config.json", []string{"database", "password", "secret", "apiKey", "token"}},
		{"/config.yml", []string{"database", "password", "secret", "api_key", "token"}},
		{"/config.yaml", []string{"database", "password", "secret", "api_key", "token"}},
	}

	var findings []Finding
	for _, ep := range envPaths {
		testURL := base + ep.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		if len(body) < 10 {
			continue
		}
		upperBody := strings.ToUpper(body)
		matched := false
		for _, marker := range ep.markers {
			if strings.Contains(upperBody, strings.ToUpper(marker)) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		findings = append(findings, withRaw(resp, body, Finding{
			CheckName:   "exposed-env-vars",
			Severity:    SeverityHigh,
			CVSS:        7.5,
			Confidence:  ConfidenceMedium,
			URL:         testURL,
			Evidence:    truncate(body, 400),
			Description: fmt.Sprintf("Environment/configuration exposed at %s: application secrets, credentials, or API keys may be disclosed", ep.path),
			Remediation: "Block access to configuration files in web server config. Move secrets to a secrets manager. Never serve config files from webroot.",
			PoC:         fmt.Sprintf("curl -s '%s'", testURL),
			References:  []string{"https://owasp.org/www-project-web-security-testing-guide/"},
		}))
		// Return on first match to avoid excessive noise
		return findings
	}
	return nil
}

// checkExposedDebugEndpoints checks common debug and profiling endpoints that
// should not be accessible in production.
func (s *Scanner) checkExposedDebugEndpoints(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	debugPaths := []struct {
		path    string
		markers []string
		desc    string
	}{
		{"/debug/pprof/", []string{"Profile", "goroutine", "heap", "allocs", "cmdline"}, "Go pprof profiling endpoint"},
		{"/actuator", []string{"_links", "self", "health", "beans", "env"}, "Spring Boot Actuator"},
		{"/actuator/env", []string{"propertySources", "activeProfiles", "systemProperties"}, "Spring Boot Actuator environment (may contain secrets)"},
		{"/_debug", []string{"debug", "trace", "stack", "heap"}, "Debug endpoint"},
		{"/phpinfo.php", []string{"PHP Version", "phpinfo()", "Configuration"}, "PHP info page exposing server configuration"},
		{"/_profiler", []string{"profiler", "token", "collector"}, "Symfony profiler"},
		{"/debug/vars", []string{"cmdline", "memstats"}, "Go expvar debug variables"},
	}

	var findings []Finding
	for _, dp := range debugPaths {
		testURL := base + dp.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		matched := false
		matchCount := 0
		for _, marker := range dp.markers {
			if strings.Contains(body, marker) {
				matchCount++
			}
		}
		// Require at least 2 markers to reduce false positives
		if matchCount >= 2 {
			matched = true
		}
		if !matched {
			continue
		}
		findings = append(findings, withRaw(resp, body, Finding{
			CheckName:   "exposed-debug-endpoints",
			Severity:    SeverityHigh,
			CVSS:        7.5,
			Confidence:  ConfidenceHigh,
			URL:         testURL,
			Evidence:    truncate(body, 400),
			Description: fmt.Sprintf("%s exposed at %s: may reveal internal state, environment variables, memory contents, or application secrets", dp.desc, dp.path),
			Remediation: "Disable debug endpoints in production. Restrict access to internal networks only. Remove profiling middleware from production builds.",
			PoC:         fmt.Sprintf("curl -s '%s'", testURL),
			References:  []string{"https://owasp.org/www-project-web-security-testing-guide/"},
		}))
	}
	return findings
}
