package main

import (
	"context"
	"fmt"
	"time"

	"github.com/loudmumble/pry/pkg/ai"
)

func (a *App) resolveAIProvider(providerName string) (ai.Provider, error) {
	if a.aiRegistry == nil {
		return nil, fmt.Errorf("AI registry not initialized")
	}
	var p ai.Provider
	if providerName != "" {
		p = a.aiRegistry.Get(providerName)
	}
	if p == nil {
		p = a.aiRegistry.Active()
	}
	if p == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	return p, nil
}

// AiDiscoverChains analyzes current scanner findings (or supplied findings) to
// identify multi-step exploit chains.
func (a *App) AiDiscoverChains(providerName string, cc ai.ChainContext) ([]ai.AttackChain, error) {
	p, err := a.resolveAIProvider(providerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return ai.DiscoverChains(ctx, p, cc)
}

// AiTriageFinding uses the configured AI provider to triage a finding for
// exploitability, false-positive likelihood, and next verification steps.
func (a *App) AiTriageFinding(providerName string, tc ai.TriageContext) (*ai.TriageResult, error) {
	p, err := a.resolveAIProvider(providerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return ai.TriageFinding(ctx, p, tc)
}

// AiGeneratePayloads generates targeted security testing payloads for a
// parameter/endpoint context.
func (a *App) AiGeneratePayloads(providerName string, pctx ai.PayloadContext) ([]string, error) {
	p, err := a.resolveAIProvider(providerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return ai.GeneratePayloads(ctx, p, pctx)
}

// AiGenerateWAFBypasses generates WAF bypass variants for a blocked payload.
func (a *App) AiGenerateWAFBypasses(providerName string, wc ai.WAFBypassContext) (*ai.WAFBypass, error) {
	p, err := a.resolveAIProvider(providerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return ai.GenerateWAFBypasses(ctx, p, wc)
}

// AiGenerateRemediation generates concrete remediation guidance and code patches
// for a vulnerability finding.
func (a *App) AiGenerateRemediation(providerName string, rc ai.RemediationContext) (*ai.RemediationCode, error) {
	p, err := a.resolveAIProvider(providerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return ai.GenerateRemediation(ctx, p, rc)
}

// TrafficIntelligenceSummary bundles the deterministic API map and passive
// intelligence findings extracted from proxy history.
type TrafficIntelligenceSummary struct {
	APIMap   map[string][]ai.EndpointInfo `json:"api_map"`
	Findings []ai.IntelFinding            `json:"findings"`
	Analyzed int                          `json:"analyzed"`
}

// AiAnalyzeTraffic runs the deterministic TrafficIntelligence engine over the
// current proxy history to build an API map and flag IDOR / privilege / secret patterns.
func (a *App) AiAnalyzeTraffic() (TrafficIntelligenceSummary, error) {
	ti := ai.NewTrafficIntelligence(nil)
	entries := a.GetHistory(500, 0)
	for _, e := range entries {
		ti.AnalyzeEntry(map[string]interface{}{
			"url":              e.URL,
			"method":           e.Method,
			"request_headers":  e.RequestHeaders,
			"response_status":  e.ResponseStatus,
			"response_headers": e.ResponseHeaders,
			"response_body":    string(e.ResponseBody),
		})
	}
	return TrafficIntelligenceSummary{
		APIMap:   ti.GetAPIMap(),
		Findings: ti.GetFindings(),
		Analyzed: len(entries),
	}, nil
}
