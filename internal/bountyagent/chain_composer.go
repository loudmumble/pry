package bountyagent

import (
	"context"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/validator"
)

type ChainComposer struct {
	rules []ChainRule
}

type ChainRule struct {
	Name      string
	Trigger   string
	Amplifier string
	Technique func(trigger, amplifier scanner.Finding) *scanner.Finding
}

type ChainedFinding struct {
	Trigger   ValidatedFinding `json:"trigger"`
	Amplifier ValidatedFinding `json:"amplifier"`
	Result    scanner.Finding  `json:"result"`
}

func NewChainComposer() *ChainComposer {
	composer := &ChainComposer{}
	composer.registerDefaultRules()
	return composer
}

func (c *ChainComposer) registerDefaultRules() {
	c.rules = []ChainRule{
		{
			Name:      "Open Redirect → SSRF",
			Trigger:   "open-redirect",
			Amplifier: "ssrf",
			Technique: c.chainRedirectToSSRF,
		},
		{
			Name:      "XSS → Account Takeover",
			Trigger:   "xss",
			Amplifier: "auth",
			Technique: c.chainXSSToATO,
		},
		{
			Name:      "IDOR + CSRF → Mass Modification",
			Trigger:   "idor",
			Amplifier: "csrf",
			Technique: c.chainIDORWithCSRF,
		},
		{
			Name:      "Info Disclosure → Auth Bypass",
			Trigger:   "info-disclosure",
			Amplifier: "auth-bypass",
			Technique: c.chainInfoToAuthBypass,
		},
		{
			Name:      "SSTI → RCE",
			Trigger:   "ssti",
			Amplifier: "rce",
			Technique: c.chainSSTItoRCE,
		},
	}
}

func (c *ChainComposer) Compose(validated []ValidatedFinding) []ChainedFinding {
	var chains []ChainedFinding

	for i, trigger := range validated {
		for j, amplifier := range validated {
			if i == j {
				continue
			}

			for _, rule := range c.rules {
				if c.matchesRule(trigger.Finding, rule.Trigger) && c.matchesRule(amplifier.Finding, rule.Amplifier) {
					if chained := rule.Technique(trigger.Finding, amplifier.Finding); chained != nil {
						chains = append(chains, ChainedFinding{
							Trigger:   trigger,
							Amplifier: amplifier,
							Result:    *chained,
						})
					}
				}
			}
		}
	}

	return chains
}

func (c *ChainComposer) matchesRule(f scanner.Finding, pattern string) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, strings.ToLower(pattern))
}

func (c *ChainComposer) chainRedirectToSSRF(redirect, ssrf scanner.Finding) *scanner.Finding {
	if redirect.URL == "" || ssrf.URL == "" {
		return nil
	}

	return &scanner.Finding{
		CheckName:  "chain-redirect-to-ssrf",
		Severity:   scanner.SeverityCritical,
		CVSS:       9.1,
		Confidence: scanner.ConfidenceHigh,
		URL:        ssrf.URL,
		Evidence: fmt.Sprintf(
			"Open redirect at %s can be chained with SSRF at %s to access internal resources.",
			redirect.URL, ssrf.URL),
		Description: "Attack Chain: Open Redirect → SSRF. An attacker can use the redirect vulnerability to access internal resources " +
			"that are not directly reachable, escalating an open redirect to a full SSRF attack.",
		Remediation: "Fix both the open redirect (validate redirect targets) and SSRF (block internal IP ranges) vulnerabilities.",
		PoC:         fmt.Sprintf("1. Use redirect: %s\n2. Target internal resource via SSRF payload", redirect.URL),
	}
}

func (c *ChainComposer) chainXSSToATO(xss, auth scanner.Finding) *scanner.Finding {
	if xss.URL == "" {
		return nil
	}

	return &scanner.Finding{
		CheckName:  "chain-xss-to-ato",
		Severity:   scanner.SeverityCritical,
		CVSS:       9.8,
		Confidence: scanner.ConfidenceHigh,
		URL:        xss.URL,
		Evidence: fmt.Sprintf(
			"XSS at %s can be used to steal session tokens and perform account takeover.",
			xss.URL),
		Description: "Attack Chain: XSS → Account Takeover. Stored/reflected XSS can be used to inject malicious scripts " +
			"that steal session cookies or OAuth tokens, enabling full account takeover.",
		Remediation: "Implement Content Security Policy, HttpOnly cookies, and input sanitization.",
		PoC:         fmt.Sprintf("Inject payload at %s to steal auth tokens via document.cookie", xss.URL),
	}
}

func (c *ChainComposer) chainIDORWithCSRF(idor, csrf scanner.Finding) *scanner.Finding {
	if idor.URL == "" {
		return nil
	}

	return &scanner.Finding{
		CheckName:  "chain-idor-csrf",
		Severity:   scanner.SeverityHigh,
		CVSS:       8.6,
		Confidence: scanner.ConfidenceMedium,
		URL:        idor.URL,
		Evidence: fmt.Sprintf(
			"IDOR at %s combined with CSRF enables mass data modification.",
			idor.URL),
		Description: "Attack Chain: IDOR + CSRF → Mass Modification. IDOR allows access to other users' resources, " +
			"while CSRF forces authenticated users to unknowingly modify their own data.",
		Remediation: "Implement proper authorization checks and CSRF tokens on all state-changing endpoints.",
		PoC:         fmt.Sprintf("1. Identify IDOR at %s\n2. Craft CSRF payload to modify resources", idor.URL),
	}
}

func (c *ChainComposer) chainInfoToAuthBypass(info, authBypass scanner.Finding) *scanner.Finding {
	if info.URL == "" {
		return nil
	}

	return &scanner.Finding{
		CheckName:  "chain-info-to-auth-bypass",
		Severity:   scanner.SeverityCritical,
		CVSS:       9.8,
		Confidence: scanner.ConfidenceHigh,
		URL:        info.URL,
		Evidence: fmt.Sprintf(
			"Information disclosure at %s reveals credentials that enable authentication bypass.",
			info.URL),
		Description: "Attack Chain: Information Disclosure → Authentication Bypass. Exposed API keys, tokens, or " +
			"credentials found in JavaScript/config files can be used to bypass authentication entirely.",
		Remediation: "Remove hardcoded credentials, rotate exposed keys, and implement proper secret management.",
		PoC:         fmt.Sprintf("Extract credentials from %s and use them to authenticate as admin", info.URL),
	}
}

func (c *ChainComposer) chainSSTItoRCE(ssti, rce scanner.Finding) *scanner.Finding {
	if ssti.URL == "" {
		return nil
	}

	return &scanner.Finding{
		CheckName:  "chain-ssti-to-rce",
		Severity:   scanner.SeverityCritical,
		CVSS:       10.0,
		Confidence: scanner.ConfidenceHigh,
		URL:        ssti.URL,
		Evidence: fmt.Sprintf(
			"SSTI at %s can be escalated to full RCE via template engine gadgets.",
			ssti.URL),
		Description: "Attack Chain: SSTI → RCE. Server-Side Template Injection can be escalated to Remote Code Execution " +
			"by exploiting template engine features like filter chaining or class loader access.",
		Remediation: "Never pass user input to template engines. Use sandboxed templates and strict input validation.",
		PoC:         fmt.Sprintf("1. Confirm SSTI at %s\n2. Escalate to RCE using engine-specific gadgets", ssti.URL),
	}
}

func (c *ChainComposer) ValidateChains(ctx context.Context, chains []ChainedFinding, validators *validator.Registry) []ChainedFinding {
	var validated []ChainedFinding

	for _, chain := range chains {
		results := validators.ValidateAll(ctx, chain.Result)
		for _, result := range results {
			if result.Validated {
				chain.Result.Confidence = scanner.ConfidenceHigh
				validated = append(validated, chain)
				break
			}
		}
	}

	return validated
}
