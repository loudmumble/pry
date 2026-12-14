package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/bounty"
	"github.com/loudmumble/pry/internal/bountyagent"
	"github.com/loudmumble/pry/internal/interactsh"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/targets"
	"github.com/loudmumble/pry/internal/validator"
	"github.com/spf13/cobra"
)

// ─── Root bounty command ────────────────────────────────────────────────────

var bountyCmd = &cobra.Command{
	Use:   "bounty",
	Short: "Autonomous bug bounty hunting — zero false positives",
	Long: `Autonomous bug bounty platform powered by XBOW-style deterministic
validation and Carlini-style multi-agent critique. Every reported finding
has deterministic proof — zero false positives.`,
}

// ─── pry bounty hunt ────────────────────────────────────────────────────────

var huntFlags struct {
	critique        bool
	autoSubmit      bool
	unconfirmed     bool
	provider        string
	model           string
	profile         string
	jsonOutput      bool
	scanLimit       int
	nucleiLimit     int
	authLimit       int
	rateLimit       int
	preset          string
	timeout         int
	minSeverity     string
	webhook         string
	excludeChecks   []string
	tiered          bool
	providerTimeout int
	externalToolsRL int
}

var huntCmd = &cobra.Command{
	Use:   "hunt <target-id>",
	Short: "Run autonomous bounty hunt against a target",
	Long: `Runs the full autonomous bounty hunting loop:
  1. Recon — crawl and discover endpoints
  2. Hypothesis — AI generates attack hypotheses
  3. Explore — AI-driven probing with tools
  4. Scan — active vulnerability scanning
  5. Validate — deterministic proof for every finding
  6. Critique — independent AI reproduction
  7. Report — generate formatted reports
  8. Submit — send to platform (if --auto-submit)`,
	Example: `  pry bounty hunt acme-corp
  pry bounty hunt acme-corp --critique --profile deep
  pry bounty hunt acme-corp --auto-submit --provider anthropic`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetID := args[0]

		// Open target store
		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return fmt.Errorf("open target store: %w", err)
		}
		defer store.Close()

		target, err := store.Get(targetID)
		if err != nil {
			return fmt.Errorf("target %q not found: %w", targetID, err)
		}

		// Setup validator registry
		oob := interactsh.New("")
		oob.Register()
		defer oob.Deregister()

		vals := validator.NewRegistry(validator.WithInteractsh(oob))
		scan := scanner.New(5, 10*time.Second)
		scan.OOBClient = oob

		// Setup bounty platforms
		bountyCfg := bounty.LoadConfig()
		platforms := bounty.NewRegistry(bountyCfg)

		// Agent config — clean precedence: defaults → file+env → CLI
		cfg := bountyagent.DefaultConfig()

		// Load per-target hunt config if available
		huntStore, err := bountyagent.OpenHuntConfigStore()
		if err == nil {
			if huntCfg, huntErr := huntStore.Get(targetID); huntErr == nil {
				if huntCfg.ScanProfile != "" {
					cfg.ScanProfile = huntCfg.ScanProfile
				}
				if huntCfg.CrawlDepth > 0 {
					cfg.CrawlDepth = huntCfg.CrawlDepth
				}
				if huntCfg.MaxCrawlPages > 0 {
					cfg.MaxCrawlPages = huntCfg.MaxCrawlPages
				}
				if huntCfg.ScanLimit > 0 {
					cfg.ScanLimit = huntCfg.ScanLimit
				}
				if huntCfg.NucleiLimit > 0 {
					cfg.NucleiLimit = huntCfg.NucleiLimit
				}
				if huntCfg.AuthLimit > 0 {
					cfg.AuthLimit = huntCfg.AuthLimit
				}
				if huntCfg.RateLimit > 0 {
					cfg.RateLimit = huntCfg.RateLimit
				}
				if huntCfg.ExternalToolRateLimit > 0 {
					cfg.ExternalToolRateLimit = huntCfg.ExternalToolRateLimit
				}
				if huntCfg.HuntTimeoutMinutes > 0 {
					cfg.HuntTimeoutMinutes = huntCfg.HuntTimeoutMinutes
				}
				if huntCfg.MinSeverity != "" {
					cfg.MinSeverity = huntCfg.MinSeverity
				}
				if len(huntCfg.ExcludeChecks) > 0 {
					cfg.ExcludeChecks = huntCfg.ExcludeChecks
				}
				if huntCfg.WebhookURL != "" {
					cfg.WebhookURL = huntCfg.WebhookURL
				}
				if huntCfg.ProviderTimeout > 0 {
					cfg.ProviderTimeout = huntCfg.ProviderTimeout
				}
				cfg.JSDiscoveryEnabled = huntCfg.JSDicovery
				cfg.ParamDiscovery = huntCfg.ParamDiscovery
				cfg.SubdomainEnum = huntCfg.SubdomainEnum
				cfg.CritiqueEnabled = huntCfg.Critique
				cfg.AutoSubmit = huntCfg.AutoSubmit
				cfg.TieredModels = huntCfg.TieredModels
				cfg.CheckpointEnabled = true

				mapRole := func(provider, model, baseURL string, rc *bountyagent.RoleConfig) {
					if provider != "" {
						rc.Provider = provider
					}
					if model != "" {
						rc.Model = model
					}
					if baseURL != "" {
						rc.BaseURL = baseURL
					}
				}
				mapRole(huntCfg.OrchestratorProvider, huntCfg.OrchestratorModel, huntCfg.OrchestratorURL, &cfg.Roles.Orchestrator)
				mapRole(huntCfg.CoderProvider, huntCfg.CoderModel, huntCfg.CoderURL, &cfg.Roles.Coder)
				mapRole(huntCfg.OracleProvider, huntCfg.OracleModel, huntCfg.OracleURL, &cfg.Roles.Oracle)
				mapRole(huntCfg.SecurityProvider, huntCfg.SecurityModel, huntCfg.SecurityURL, &cfg.Roles.Security)
				mapRole(huntCfg.CritiqueProvider, huntCfg.CritiqueModel, huntCfg.CritiqueURL, &cfg.Roles.Critique)
			}
		}

		// Layer 1: Load default roles from config file + env vars, preserving any per-target overrides
		defaultRoles := bountyagent.LoadModelRoles()
		if cfg.Roles.Orchestrator.Provider == "" {
			cfg.Roles.Orchestrator = defaultRoles.Orchestrator
		}
		if cfg.Roles.Coder.Provider == "" {
			cfg.Roles.Coder = defaultRoles.Coder
		}
		if cfg.Roles.Oracle.Provider == "" {
			cfg.Roles.Oracle = defaultRoles.Oracle
		}
		if cfg.Roles.Security.Provider == "" {
			cfg.Roles.Security = defaultRoles.Security
		}
		if cfg.Roles.Critique.Provider == "" {
			cfg.Roles.Critique = defaultRoles.Critique
		}

		if huntFlags.preset != "" {
			if preset := bountyagent.GetPreset(huntFlags.preset); preset != nil {
				cfg.Roles = preset.Roles
				if preset.ScanProfile != "" {
					cfg.ScanProfile = preset.ScanProfile
				}
			} else {
				return fmt.Errorf("unknown preset %q (valid: webapp, api, spa, mobile, source, wasm, speedrun, dual, dual-reverse)", huntFlags.preset)
			}
		}

		// Layer 2: Apply CLI overrides (highest priority)
		if huntFlags.provider != "" {
			cfg.Roles.Orchestrator.Provider = huntFlags.provider
		}
		if huntFlags.model != "" {
			cfg.Roles.Orchestrator.Model = huntFlags.model
		}
		if huntFlags.profile != "" {
			cfg.ScanProfile = huntFlags.profile
		}
		if cmd.Flags().Changed("critique") {
			cfg.CritiqueEnabled = huntFlags.critique
		}
		if cmd.Flags().Changed("auto-submit") {
			cfg.AutoSubmit = huntFlags.autoSubmit
		}
		if huntFlags.unconfirmed {
			cfg.ValidationRequired = false
		}
		if cmd.Flags().Changed("tiered") {
			cfg.TieredModels = huntFlags.tiered
		}
		if huntFlags.timeout > 0 {
			cfg.HuntTimeoutMinutes = huntFlags.timeout
		}
		if huntFlags.minSeverity != "" {
			cfg.MinSeverity = huntFlags.minSeverity
		}
		if huntFlags.webhook != "" {
			cfg.WebhookURL = huntFlags.webhook
		}
		if len(huntFlags.excludeChecks) > 0 {
			cfg.ExcludeChecks = huntFlags.excludeChecks
		}
		if huntFlags.providerTimeout > 0 {
			cfg.ProviderTimeout = huntFlags.providerTimeout
		}
		if huntFlags.externalToolsRL > 0 {
			cfg.ExternalToolRateLimit = huntFlags.externalToolsRL
		}

		// Layer 3: Apply configurable limits from CLI
		if huntFlags.scanLimit > 0 {
			cfg.ScanLimit = huntFlags.scanLimit
		}
		if huntFlags.nucleiLimit > 0 {
			cfg.NucleiLimit = huntFlags.nucleiLimit
		}
		if huntFlags.authLimit > 0 {
			cfg.AuthLimit = huntFlags.authLimit
		}
		if huntFlags.rateLimit > 0 {
			cfg.RateLimit = huntFlags.rateLimit
		}

		aiRegistry := loadCLIRegistry(home)

		agent := bountyagent.New(aiRegistry, scan, vals, platforms, store, oob, ai.ToolDeps{}, cfg)

		// Setup cancellation
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt)
		go func() {
			<-sigCh
			fmt.Fprintln(cmd.ErrOrStderr(), "\nStopping hunt...")
			agent.Stop()
			cancel()
		}()

		// Run hunt with progress output
		fmt.Fprintf(cmd.ErrOrStderr(), "Starting bounty hunt on %s (%s)...\n", target.Name, target.ID)

		result, err := agent.Hunt(ctx, *target, func(step bountyagent.HuntStep) {
			if !huntFlags.jsonOutput {
				fmt.Fprintf(cmd.ErrOrStderr(), "[%s] %s\n", step.Phase, step.Message)
			}
		})
		if err != nil && result == nil {
			return err
		}

		if huntFlags.jsonOutput {
			out, _ := marshalJSON(result)
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			printHuntSummary(cmd, result)
		}

		if huntStore != nil && result != nil {
			_ = huntStore.RecordHuntResult(targetID, result.Duration.Seconds(), len(result.RawFindings), len(result.ValidatedFindings))
		}

		return nil
	},
}

func printHuntSummary(cmd *cobra.Command, r *bountyagent.HuntResult) {
	fmt.Fprintf(cmd.OutOrStdout(), "\n══════════════════════════════════════\n")
	fmt.Fprintf(cmd.OutOrStdout(), "  BOUNTY HUNT RESULTS — %s\n", r.Target.Name)
	fmt.Fprintf(cmd.OutOrStdout(), "══════════════════════════════════════\n")
	fmt.Fprintf(cmd.OutOrStdout(), "  Duration:    %s\n", r.Duration.Round(time.Second))
	fmt.Fprintf(cmd.OutOrStdout(), "  URLs crawled: %d\n", len(r.CrawledURLs))
	fmt.Fprintf(cmd.OutOrStdout(), "  Raw findings: %d\n", len(r.RawFindings))
	fmt.Fprintf(cmd.OutOrStdout(), "  Validated:    %d\n", len(r.ValidatedFindings))
	fmt.Fprintf(cmd.OutOrStdout(), "  Confirmed:    %d (passed critique)\n", len(r.CritiquedFindings))
	fmt.Fprintf(cmd.OutOrStdout(), "  Reports:      %d\n", len(r.Reports))
	fmt.Fprintf(cmd.OutOrStdout(), "  Submitted:    %d\n", len(r.Submissions))
	fmt.Fprintf(cmd.OutOrStdout(), "══════════════════════════════════════\n\n")

	if len(r.Reports) > 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "Reports:")
		for i, report := range r.Reports {
			fmt.Fprintf(cmd.OutOrStdout(), "  %d. [%s] %s\n", i+1, strings.ToUpper(report.Severity), report.Title)
		}
	}
}

// ─── pry bounty target ──────────────────────────────────────────────────────

var targetCmd = &cobra.Command{
	Use:   "target",
	Short: "Manage bounty targets",
}

var targetAddFlags struct {
	name       string
	platform   string
	programID  string
	targetType string
}

var targetAddCmd = &cobra.Command{
	Use:   "add <url>...",
	Short: "Add a new target",
	Example: `  pry bounty target add https://acme.com --name "Acme Corp" --platform hackerone --program acme-corp
  pry bounty target add https://api.acme.com https://acme.com/app --name "Acme" --type api`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return err
		}
		defer store.Close()

		t := targets.Target{
			Name: targetAddFlags.name,
			Type: targets.TargetType(targetAddFlags.targetType),
			URLs: args,
			Platform: targets.PlatformInfo{
				Platform:  targetAddFlags.platform,
				ProgramID: targetAddFlags.programID,
			},
		}
		if t.Name == "" {
			t.Name = args[0]
		}
		if t.Type == "" {
			t.Type = targets.TargetWeb
		}

		if err := store.Add(t); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Target added: %s\n", t.Name)
		return nil
	},
}

var targetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all targets",
	RunE: func(cmd *cobra.Command, args []string) error {
		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return err
		}
		defer store.Close()

		tgts, err := store.List()
		if err != nil {
			return err
		}

		if len(tgts) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No targets configured. Add one with: pry bounty target add <url>")
			return nil
		}

		w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tTYPE\tPLATFORM\tURLs")
		for _, t := range tgts {
			urls := strings.Join(t.URLs, ", ")
			if len(urls) > 60 {
				urls = urls[:57] + "..."
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
				t.ID, t.Name, t.Type, t.Platform.Platform, urls)
		}
		w.Flush()
		return nil
	},
}

// ─── pry bounty validate ────────────────────────────────────────────────────

var validateCmd = &cobra.Command{
	Use:   "validate <finding-json>",
	Short: "Run deterministic validators against a finding",
	Example: `  pry bounty validate '{"check_name":"sqli-time","url":"https://example.com/?id=1","payload":"1 AND SLEEP(5)"}'
  echo '{"check_name":"open-redirect","url":"https://example.com/?next=http://evil.com","payload":"http://evil.com"}' | pry bounty validate -`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		input := args[0]
		if input == "-" {
			data, _ := os.ReadFile("/dev/stdin")
			input = string(data)
		}

		var finding scanner.Finding
		if err := json.Unmarshal([]byte(input), &finding); err != nil {
			return fmt.Errorf("parse finding JSON: %w", err)
		}

		vals := validator.NewRegistry()
		results := vals.ValidateAll(context.Background(), finding)

		out, _ := marshalJSON(results)
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

// ─── pry bounty platforms ───────────────────────────────────────────────────

var platformsCmd = &cobra.Command{
	Use:   "platforms",
	Short: "Manage bug bounty platform connections",
}

var platformsListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show configured platforms",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := bounty.LoadConfig()
		w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PLATFORM\tENABLED\tAPI KEY\tDEFAULT")
		for name, pc := range cfg.Platforms {
			keyStatus := "not set"
			if pc.APIKey != "" {
				keyStatus = "configured"
			}
			isDefault := ""
			if name == cfg.DefaultPlatform {
				isDefault = "*"
			}
			fmt.Fprintf(w, "%s\t%v\t%s\t%s\n", name, pc.Enabled, keyStatus, isDefault)
		}
		w.Flush()
		return nil
	},
}

// ─── pry bounty config ──────────────────────────────────────────────────────

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "View and modify bounty configuration",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show current bounty configuration",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := bounty.LoadConfig()
		out, _ := marshalJSON(cfg)
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

var configSetCmd = &cobra.Command{
	Use:   "set <key> <value>",
	Short: "Set a bounty configuration value",
	Example: `  pry bounty config set auto_submit false
  pry bounty config set min_severity high
  pry bounty config set default_platform bugcrowd`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := bounty.LoadConfig()
		key, value := args[0], args[1]

		switch key {
		case "auto_submit":
			cfg.AutoSubmit = value == "true"
		case "review_before_submit":
			cfg.ReviewBeforeSubmit = value == "true"
		case "default_platform":
			cfg.DefaultPlatform = value
		case "min_severity":
			cfg.MinSeverity = value
		case "min_confidence":
			fmt.Sscanf(value, "%f", &cfg.MinConfidence)
		default:
			return fmt.Errorf("unknown config key: %s (valid: auto_submit, review_before_submit, default_platform, min_severity, min_confidence)", key)
		}

		if err := bounty.SaveConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Set %s = %s\n", key, value)
		return nil
	},
}

// ─── pry bounty hunt-config ─────────────────────────────────────────────────

var huntConfigCmd = &cobra.Command{
	Use:   "hunt-config",
	Short: "Manage per-target hunt configurations",
}

var huntConfigShowCmd = &cobra.Command{
	Use:   "show <target-id>",
	Short: "Show hunt config for a target",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := bountyagent.OpenHuntConfigStore()
		if err != nil {
			return err
		}
		cfg, err := store.Get(args[0])
		if err != nil {
			return err
		}
		out, _ := marshalJSON(cfg)
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

var huntConfigSetCmd = &cobra.Command{
	Use:   "set <target-id> <key> <value>",
	Short: "Set a hunt config value for a target",
	Example: `  pry bounty hunt-config set acme-corp scan_profile deep
  pry bounty hunt-config set acme-corp rate_limit 5
  pry bounty hunt-config set acme-corp critique true`,
	Args: cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := bountyagent.OpenHuntConfigStore()
		if err != nil {
			return err
		}
		cfg, err := store.Get(args[0])
		if err != nil {
			return err
		}
		key, value := args[1], args[2]

		switch key {
		case "scan_profile":
			cfg.ScanProfile = value
		case "auth_profile_name":
			cfg.AuthProfileName = value
		case "notes":
			cfg.Notes = value
		case "critique":
			cfg.Critique = value == "true"
		case "auto_submit":
			cfg.AutoSubmit = value == "true"
		case "js_discovery":
			cfg.JSDicovery = value == "true"
		case "param_discovery":
			cfg.ParamDiscovery = value == "true"
		case "subdomain_enum":
			cfg.SubdomainEnum = value == "true"
		case "crawl_depth":
			fmt.Sscanf(value, "%d", &cfg.CrawlDepth)
		case "max_crawl_pages":
			fmt.Sscanf(value, "%d", &cfg.MaxCrawlPages)
		case "scan_limit":
			fmt.Sscanf(value, "%d", &cfg.ScanLimit)
		case "nuclei_limit":
			fmt.Sscanf(value, "%d", &cfg.NucleiLimit)
		case "auth_limit":
			fmt.Sscanf(value, "%d", &cfg.AuthLimit)
		case "rate_limit":
			fmt.Sscanf(value, "%d", &cfg.RateLimit)
		case "orchestrator_provider":
			cfg.OrchestratorProvider = value
		case "orchestrator_model":
			cfg.OrchestratorModel = value
		case "orchestrator_url":
			cfg.OrchestratorURL = value
		case "coder_provider":
			cfg.CoderProvider = value
		case "coder_model":
			cfg.CoderModel = value
		case "coder_url":
			cfg.CoderURL = value
		case "oracle_provider":
			cfg.OracleProvider = value
		case "oracle_model":
			cfg.OracleModel = value
		case "oracle_url":
			cfg.OracleURL = value
		case "security_provider":
			cfg.SecurityProvider = value
		case "security_model":
			cfg.SecurityModel = value
		case "security_url":
			cfg.SecurityURL = value
		case "critique_provider":
			cfg.CritiqueProvider = value
		case "critique_model":
			cfg.CritiqueModel = value
		case "critique_url":
			cfg.CritiqueURL = value
		case "hunt_timeout":
			fmt.Sscanf(value, "%d", &cfg.HuntTimeoutMinutes)
		case "min_severity":
			cfg.MinSeverity = value
		case "webhook_url":
			cfg.WebhookURL = value
		case "tiered_models":
			cfg.TieredModels = value == "true"
		case "external_tool_rate_limit":
			fmt.Sscanf(value, "%d", &cfg.ExternalToolRateLimit)
		default:
			return fmt.Errorf("unknown key: %s", key)
		}

		if err := store.Save(cfg); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Set %s.%s = %s\n", args[0], key, value)
		return nil
	},
}

var huntConfigListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all hunt configs",
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := bountyagent.OpenHuntConfigStore()
		if err != nil {
			return err
		}
		configs, err := store.List()
		if err != nil {
			return err
		}
		if len(configs) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No hunt configs found.")
			return nil
		}
		w := new(tabwriter.Writer)
		w.Init(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "TARGET\tPROFILE\tSCAN LIMIT\tRATE LIMIT\tHUNTS\tVALIDATED")
		for _, c := range configs {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\n",
				c.TargetID, c.ScanProfile, c.ScanLimit, c.RateLimit, c.HuntCount, c.ValidatedFindings)
		}
		w.Flush()
		return nil
	},
}

// ─── pry bounty resume ──────────────────────────────────────────────────────

var resumeCmd = &cobra.Command{
	Use:   "resume <target-id>",
	Short: "Resume an interrupted hunt from checkpoint",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetID := args[0]
		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return fmt.Errorf("open target store: %w", err)
		}
		defer store.Close()

		target, err := store.Get(targetID)
		if err != nil {
			return fmt.Errorf("target %q not found: %w", targetID, err)
		}

		huntStore, err := bountyagent.OpenHuntConfigStore()
		if err != nil {
			return err
		}
		huntCfg, err := huntStore.Get(targetID)
		if err != nil {
			return err
		}

		oob := interactsh.New("")
		oob.Register()
		defer oob.Deregister()

		vals := validator.NewRegistry(validator.WithInteractsh(oob))
		scan := scanner.New(5, 10*time.Second)
		scan.OOBClient = oob

		bountyCfg := bounty.LoadConfig()
		platforms := bounty.NewRegistry(bountyCfg)

		cfg := bountyagent.DefaultConfig()
		cfg.Roles = bountyagent.LoadModelRoles()
		cfg.CritiqueEnabled = huntCfg.Critique
		cfg.AutoSubmit = huntCfg.AutoSubmit
		cfg.ScanProfile = huntCfg.ScanProfile
		cfg.CrawlDepth = huntCfg.CrawlDepth
		cfg.MaxCrawlPages = huntCfg.MaxCrawlPages
		cfg.ScanLimit = huntCfg.ScanLimit
		cfg.NucleiLimit = huntCfg.NucleiLimit
		cfg.AuthLimit = huntCfg.AuthLimit
		cfg.RateLimit = huntCfg.RateLimit
		cfg.JSDiscoveryEnabled = huntCfg.JSDicovery
		cfg.ParamDiscovery = huntCfg.ParamDiscovery
		cfg.CheckpointEnabled = true

		if huntCfg.OrchestratorProvider != "" {
			cfg.Roles.Orchestrator.Provider = huntCfg.OrchestratorProvider
		}
		if huntCfg.OrchestratorModel != "" {
			cfg.Roles.Orchestrator.Model = huntCfg.OrchestratorModel
		}
		if huntCfg.CritiqueProvider != "" {
			cfg.Roles.Critique.Provider = huntCfg.CritiqueProvider
		}
		if huntCfg.CritiqueModel != "" {
			cfg.Roles.Critique.Model = huntCfg.CritiqueModel
		}

		aiRegistry := ai.NewRegistry()
		aiConfigPath := home + "/.pry/ai.json"
		if data, readErr := os.ReadFile(aiConfigPath); readErr == nil {
			var aiCfg ai.Config
			if json.Unmarshal(data, &aiCfg) == nil {
				aiRegistry.SetConfig(aiCfg)
			}
		}
		aiRegistry.InitProviders()

		agent := bountyagent.New(aiRegistry, scan, vals, platforms, store, oob, ai.ToolDeps{}, cfg)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt)
		go func() {
			<-sigCh
			fmt.Fprintln(cmd.ErrOrStderr(), "\nStopping hunt...")
			agent.Stop()
			cancel()
		}()

		fmt.Fprintf(cmd.ErrOrStderr(), "Resuming bounty hunt on %s (%s)...\n", target.Name, target.ID)

		result, err := agent.Hunt(ctx, *target, func(step bountyagent.HuntStep) {
			fmt.Fprintf(cmd.ErrOrStderr(), "[%s] %s\n", step.Phase, step.Message)
		})
		if err != nil && result == nil {
			return err
		}

		printHuntSummary(cmd, result)
		return nil
	},
}

// ─── pry bounty import-burp ─────────────────────────────────────────────────

var importBurpCmd = &cobra.Command{
	Use:   "import-burp <file> --target <target-id>",
	Short: "Import Burp Suite scope config into a target",
	Long: `Imports scope from a Burp Suite XML or JSON export file.
Supports both project options XML and scope JSON formats.
Scope patterns are converted to pry regex format and merged into the target.`,
	Example: `  pry bounty import-burp burp_scope.xml --target acme-corp
  pry bounty import-burp burp_scope.json --target acme-corp --merge`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		filePath := args[0]
		targetID, _ := cmd.Flags().GetString("target")
		merge, _ := cmd.Flags().GetBool("merge")

		include, exclude, err := bountyagent.ImportBurpScope(filePath)
		if err != nil {
			return fmt.Errorf("import burp scope: %w", err)
		}

		if len(include) == 0 && len(exclude) == 0 {
			return fmt.Errorf("no scope items found in %s", filePath)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Imported %d include patterns, %d exclude patterns\n", len(include), len(exclude))

		if targetID == "" {
			fmt.Fprintln(cmd.OutOrStdout(), "\nInclude patterns:")
			for _, p := range include {
				fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", p)
			}
			if len(exclude) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "\nExclude patterns:")
				for _, p := range exclude {
					fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", p)
				}
			}
			return nil
		}

		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return fmt.Errorf("open target store: %w", err)
		}
		defer store.Close()

		target, err := store.Get(targetID)
		if err != nil {
			return fmt.Errorf("target %q not found: %w", targetID, err)
		}

		if merge {
			target.Scope.InScope = append(target.Scope.InScope, include...)
			target.Scope.OutOfScope = append(target.Scope.OutOfScope, exclude...)
		} else {
			target.Scope.InScope = include
			target.Scope.OutOfScope = exclude
		}

		if err := store.Update(*target); err != nil {
			return fmt.Errorf("update target: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Scope applied to target %q (%s)\n", target.Name, target.ID)
		return nil
	},
}

// ─── init ───────────────────────────────────────────────────────────────────

func init() {
	// Hunt flags
	huntCmd.Flags().BoolVar(&huntFlags.critique, "critique", true, "Enable multi-agent critique")
	huntCmd.Flags().BoolVar(&huntFlags.autoSubmit, "auto-submit", false, "Auto-submit validated findings")
	huntCmd.Flags().BoolVar(&huntFlags.unconfirmed, "report-unconfirmed", false, "Also report findings no deterministic validator confirmed (marked as not validated)")
	huntCmd.Flags().StringVar(&huntFlags.provider, "provider", "", "AI provider from AI settings (anthropic, openai, google, ollama, llama.cpp, or one you added)")
	huntCmd.Flags().StringVar(&huntFlags.model, "model", "", "Orchestrator model, or auto (default: best model the provider offers)")
	huntCmd.Flags().StringVar(&huntFlags.profile, "profile", "deep", "Scan profile (quick, normal, deep, api)")
	huntCmd.Flags().BoolVar(&huntFlags.jsonOutput, "json", false, "Output results as JSON")
	huntCmd.Flags().IntVar(&huntFlags.scanLimit, "scan-limit", 0, "Max URLs to scan (0=default 100)")
	huntCmd.Flags().IntVar(&huntFlags.nucleiLimit, "nuclei-limit", 0, "Max URLs for Nuclei (0=default 25)")
	huntCmd.Flags().IntVar(&huntFlags.authLimit, "auth-limit", 0, "Max URLs for auth differential (0=default 50)")
	huntCmd.Flags().IntVar(&huntFlags.rateLimit, "rate-limit", 0, "Requests/sec rate limit (0=default 1)")
	huntCmd.Flags().StringVar(&huntFlags.preset, "preset", "", "Engagement preset (webapp, api, spa, mobile, source, wasm, speedrun, dual, dual-reverse)")
	huntCmd.Flags().IntVar(&huntFlags.timeout, "timeout", 0, "Max hunt duration in minutes (0=default 180)")
	huntCmd.Flags().StringVar(&huntFlags.minSeverity, "min-severity", "", "Minimum severity to report (info, low, medium, high, critical)")
	huntCmd.Flags().StringVar(&huntFlags.webhook, "webhook", "", "Webhook URL for hunt completion notification")
	huntCmd.Flags().StringSliceVar(&huntFlags.excludeChecks, "exclude-checks", nil, "Scanner checks to skip (comma-separated)")
	huntCmd.Flags().BoolVar(&huntFlags.tiered, "tiered", false, "Enable two-tier model routing")
	huntCmd.Flags().IntVar(&huntFlags.providerTimeout, "provider-timeout", 0, "AI provider request timeout in seconds")
	huntCmd.Flags().IntVar(&huntFlags.externalToolsRL, "external-tool-rate-limit", 0, "External tool concurrency limit")
	bountyCmd.AddCommand(huntCmd)

	// Target subcommands
	targetAddCmd.Flags().StringVar(&targetAddFlags.name, "name", "", "Target name")
	targetAddCmd.Flags().StringVar(&targetAddFlags.platform, "platform", "", "Bug bounty platform")
	targetAddCmd.Flags().StringVar(&targetAddFlags.programID, "program", "", "Program ID/slug")
	targetAddCmd.Flags().StringVar(&targetAddFlags.targetType, "type", "web", "Target type (web, api, mobile, source, docker)")
	targetCmd.AddCommand(targetAddCmd)
	targetCmd.AddCommand(targetListCmd)
	bountyCmd.AddCommand(targetCmd)

	// Validate
	bountyCmd.AddCommand(validateCmd)

	// Platforms
	platformsCmd.AddCommand(platformsListCmd)
	bountyCmd.AddCommand(platformsCmd)

	// Config
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configSetCmd)
	bountyCmd.AddCommand(configCmd)

	// Hunt config (per-target persistent settings)
	huntConfigCmd.AddCommand(huntConfigShowCmd)
	huntConfigCmd.AddCommand(huntConfigSetCmd)
	huntConfigCmd.AddCommand(huntConfigListCmd)
	bountyCmd.AddCommand(huntConfigCmd)

	// Resume
	bountyCmd.AddCommand(resumeCmd)

	// Import Burp scope
	importBurpCmd.Flags().String("target", "", "Target ID to apply scope to")
	importBurpCmd.Flags().Bool("merge", false, "Merge with existing scope instead of replacing")
	bountyCmd.AddCommand(importBurpCmd)

	// Models
	bountyCmd.AddCommand(modelsCmd)

	// Monitor
	bountyCmd.AddCommand(monitorCmd)

	rootCmd.AddCommand(bountyCmd)
}

// ─── pry bounty monitor ─────────────────────────────────────────────────

var monitorCmd = &cobra.Command{
	Use:   "monitor <target-id>",
	Short: "Continuously monitor a target for changes and new endpoints",
	Long: `Watches a target at regular intervals, detecting new endpoints,
content changes, and new subdomains. When changes are detected,
automatically triggers a quick scan on the new attack surface.`,
	Example: `  pry bounty monitor acme-corp-12345
  pry bounty monitor acme-corp-12345 --interval 30m`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetID := args[0]
		home, _ := os.UserHomeDir()
		store, err := targets.OpenStore(home + "/.pry/targets.db")
		if err != nil {
			return err
		}
		defer store.Close()

		target, err := store.Get(targetID)
		if err != nil {
			return fmt.Errorf("target not found: %w", err)
		}

		intervalStr, _ := cmd.Flags().GetString("interval")
		interval := 1 * time.Hour
		if intervalStr != "" {
			parsed, parseErr := time.ParseDuration(intervalStr)
			if parseErr == nil {
				interval = parsed
			}
		}

		cfg := bountyagent.DefaultMonitorConfig()
		cfg.Interval = interval

		fmt.Fprintf(cmd.ErrOrStderr(), "Monitoring %s (interval: %s). Press Ctrl+C to stop.\n", target.Name, interval)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt)
		go func() { <-sigCh; cancel() }()

		monitor := bountyagent.NewMonitor(*target, cfg, func(event bountyagent.MonitorEvent) {
			fmt.Fprintf(cmd.ErrOrStderr(), "[%s] %s %s %s\n",
				event.Timestamp.Format("15:04:05"), event.Type, event.URL, event.Detail)
		})
		monitor.Start(ctx)
		return nil
	},
}

func init() {
	monitorCmd.Flags().String("interval", "1h", "Check interval (e.g., 30m, 1h, 6h)")
}

// ─── pry bounty models ──────────────────────────────────────────────────

var modelsCmd = &cobra.Command{
	Use:   "models",
	Short: "View and configure role-specific AI model assignments",
	Long: `Each bounty agent role uses a specialized AI model:

  orchestrator — Plans attacks, generates hypotheses (needs strong reasoning)
  coder        — Writes payloads, generates exploits (needs code generation)
  oracle       — Fast validation decisions (needs speed)
  security     — Vulnerability analysis (fine-tune candidate)
  critique     — Independent reproduction (MUST differ from orchestrator)`,
}

var modelsShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show current model role assignments",
	RunE: func(cmd *cobra.Command, args []string) error {
		roles := bountyagent.LoadModelRoles()
		out, _ := marshalJSON(roles)
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

var modelsSetCmd = &cobra.Command{
	Use:   "set <role> <provider> <model> [base_url]",
	Short: "Set the model for a role",
	Long: `Set the provider and model for a role. The model can be a name the
provider serves, or auto:<role> to use the best model it currently offers
(see "pry bounty models resolve"). An empty provider ("") means the active
provider from AI settings.`,
	Example: `  pry bounty models set orchestrator anthropic auto:orchestrator
  pry bounty models set critique ollama auto:critique
  pry bounty models set coder lmstudio auto:coder
  pry bounty models set oracle llama.cpp auto:oracle http://127.0.0.1:8081`,
	Args: cobra.RangeArgs(3, 4),
	RunE: func(cmd *cobra.Command, args []string) error {
		role, provider, model := args[0], args[1], args[2]
		baseURL := ""
		if len(args) >= 4 {
			baseURL = args[3]
		}
		roles := bountyagent.LoadModelRoles()

		rc := bountyagent.RoleConfig{Provider: provider, Model: model, BaseURL: baseURL}
		switch role {
		case "orchestrator":
			roles.Orchestrator = rc
		case "coder":
			roles.Coder = rc
		case "oracle":
			roles.Oracle = rc
		case "security":
			roles.Security = rc
		case "critique":
			roles.Critique = rc
		default:
			return fmt.Errorf("unknown role %q (valid: orchestrator, coder, oracle, security, critique)", role)
		}

		if err := bountyagent.SaveModelRoles(roles); err != nil {
			return err
		}
		if baseURL != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "Set %s = %s/%s (%s)\n", role, provider, model, baseURL)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Set %s = %s/%s\n", role, provider, model)
		}
		return nil
	},
}

var modelsUrlsCmd = &cobra.Command{
	Use:   "urls",
	Short: "Show resolved provider URLs for each role",
	RunE: func(cmd *cobra.Command, args []string) error {
		roles := bountyagent.LoadModelRoles()
		providers := bountyagent.LoadProviderEndpoints()

		w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ROLE\tPROVIDER\tMODEL\tBASE URL")
		mappings := []struct {
			name string
			rc   bountyagent.RoleConfig
		}{
			{"orchestrator", roles.Orchestrator},
			{"coder", roles.Coder},
			{"oracle", roles.Oracle},
			{"security", roles.Security},
			{"critique", roles.Critique},
		}
		for _, m := range mappings {
			url, ok := bountyagent.ResolveRoleProviderURL(m.rc, providers.Endpoints)
			urlStr := url
			if !ok {
				urlStr = "(no endpoint)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.name, m.rc.Provider, m.rc.Model, urlStr)
		}
		w.Flush()
		return nil
	},
}

var providersCmd = &cobra.Command{
	Use:   "providers",
	Short: "View and configure AI provider endpoints",
}

var providersShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show configured provider endpoints",
	RunE: func(cmd *cobra.Command, args []string) error {
		providers := bountyagent.LoadProviderEndpoints()
		out, _ := marshalJSON(providers)
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

var providersSetCmd = &cobra.Command{
	Use:     "set <provider-name> <base_url>",
	Short:   "Set a provider endpoint URL",
	Example: `  pry bounty providers set ollama http://192.168.1.100:11434`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		name, baseURL := args[0], args[1]
		providers := bountyagent.LoadProviderEndpoints()
		if ep, ok := providers.Endpoints[name]; ok {
			ep.BaseURL = baseURL
			ep.Enabled = true
			providers.Endpoints[name] = ep
		} else {
			return fmt.Errorf("unknown provider %q (valid: ollama, llama.cpp)", name)
		}
		if err := bountyagent.SaveProviderEndpoints(providers); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Set provider %s URL = %s\n", name, baseURL)
		return nil
	},
}

var providersEnableCmd = &cobra.Command{
	Use:   "enable <provider-name>",
	Short: "Enable a provider endpoint",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		providers := bountyagent.LoadProviderEndpoints()
		if ep, ok := providers.Endpoints[name]; ok {
			ep.Enabled = true
			providers.Endpoints[name] = ep
		} else {
			return fmt.Errorf("unknown provider %q (valid: ollama, llama.cpp)", name)
		}
		if err := bountyagent.SaveProviderEndpoints(providers); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Enabled provider %s\n", name)
		return nil
	},
}

var providersDisableCmd = &cobra.Command{
	Use:   "disable <provider-name>",
	Short: "Disable a provider endpoint",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		providers := bountyagent.LoadProviderEndpoints()
		if ep, ok := providers.Endpoints[name]; ok {
			ep.Enabled = false
			providers.Endpoints[name] = ep
		} else {
			return fmt.Errorf("unknown provider %q (valid: ollama, llama.cpp)", name)
		}
		if err := bountyagent.SaveProviderEndpoints(providers); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Disabled provider %s\n", name)
		return nil
	},
}

var providersExampleCmd = &cobra.Command{
	Use:   "example",
	Short: "Show example bounty_providers.json with documentation",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Fprintln(cmd.OutOrStdout(), bountyagent.ExampleProvidersJSON())
		return nil
	},
}

var modelsExampleCmd = &cobra.Command{
	Use:   "example",
	Short: "Show example bounty_models.json with documentation",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Fprintln(cmd.OutOrStdout(), bountyagent.ExampleModelRolesJSON())
		return nil
	},
}

func init() {
	modelsCmd.AddCommand(modelsShowCmd)
	modelsCmd.AddCommand(modelsSetCmd)
	modelsCmd.AddCommand(modelsExampleCmd)
	modelsCmd.AddCommand(modelsUrlsCmd)
	modelsCmd.AddCommand(modelsResolveCmd)
	modelsCmd.AddCommand(modelsListCmd)

	providersCmd.AddCommand(providersShowCmd)
	providersCmd.AddCommand(providersSetCmd)
	providersCmd.AddCommand(providersEnableCmd)
	providersCmd.AddCommand(providersDisableCmd)
	providersCmd.AddCommand(providersExampleCmd)
	bountyCmd.AddCommand(providersCmd)
}

// loadCLIRegistry loads the AI settings the GUI saves (~/.pry/ai_config.json),
// falling back to the older ~/.pry/ai.json.
func loadCLIRegistry(home string) *ai.Registry {
	reg := ai.NewRegistry()
	dir := home + "/.pry"
	if _, err := os.Stat(dir + "/ai_config.json"); err == nil {
		if err := reg.LoadConfig(dir); err != nil {
			fmt.Fprintf(os.Stderr, "warning: AI settings: %v\n", err)
		}
	} else if data, readErr := os.ReadFile(dir + "/ai.json"); readErr == nil {
		var aiCfg ai.Config
		if json.Unmarshal(data, &aiCfg) == nil {
			ai.MigrateLegacyModels(&aiCfg)
			reg.SetConfig(aiCfg)
		}
	}
	reg.InitProviders()
	return reg
}

var modelsResolveCmd = &cobra.Command{
	Use:   "resolve",
	Short: "Show the concrete model each role would use now",
	Long: `Asks each role's provider for its current models and shows what a hunt
started now would use. Roles set to auto:<role> follow the provider's newest
and best models; a named model that is no longer offered is replaced.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		home, _ := os.UserHomeDir()
		reg := loadCLIRegistry(home)
		cfg := bountyagent.DefaultConfig()
		cfg.Roles = bountyagent.LoadModelRoles()
		agent := bountyagent.New(reg, nil, nil, nil, nil, nil, ai.ToolDeps{}, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		for _, line := range agent.ResolveRoles(ctx) {
			fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		return nil
	},
}

var modelsListCmd = &cobra.Command{
	Use:   "list [provider]",
	Short: "List a provider's chat models, best first",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		home, _ := os.UserHomeDir()
		reg := loadCLIRegistry(home)
		name := reg.Config().ActiveProvider
		if len(args) == 1 {
			name = args[0]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		models, err := reg.ChatModels(ctx, name, ai.RoleChat, true)
		if err != nil {
			return err
		}
		for _, m := range models {
			fmt.Fprintln(cmd.OutOrStdout(), m)
		}
		return nil
	},
}
