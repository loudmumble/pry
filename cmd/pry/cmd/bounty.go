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
	critique   bool
	autoSubmit bool
	provider   string
	model      string
	profile    string
	jsonOutput bool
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

		// Agent config
		cfg := bountyagent.DefaultConfig()
		cfg.CritiqueEnabled = huntFlags.critique
		cfg.AutoSubmit = huntFlags.autoSubmit
		// Override orchestrator role from CLI flags
		if huntFlags.provider != "" {
			cfg.Roles.Orchestrator.Provider = huntFlags.provider
		}
		if huntFlags.model != "" {
			cfg.Roles.Orchestrator.Model = huntFlags.model
		}
		// Load role assignments from config file + env vars
		cfg.Roles = bountyagent.LoadModelRoles()
		if huntFlags.provider != "" {
			cfg.Roles.Orchestrator.Provider = huntFlags.provider
		}
		if huntFlags.model != "" {
			cfg.Roles.Orchestrator.Model = huntFlags.model
		}
		if huntFlags.profile != "" {
			cfg.ScanProfile = huntFlags.profile
		}

		// Initialize AI registry from ~/.pry/ai.json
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
			out, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			printHuntSummary(cmd, result)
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

		out, _ := json.MarshalIndent(results, "", "  ")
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
		out, _ := json.MarshalIndent(cfg, "", "  ")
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
		default:
			return fmt.Errorf("unknown config key: %s", key)
		}

		if err := bounty.SaveConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Set %s = %s\n", key, value)
		return nil
	},
}

// ─── init ───────────────────────────────────────────────────────────────────

func init() {
	// Hunt flags
	huntCmd.Flags().BoolVar(&huntFlags.critique, "critique", true, "Enable multi-agent critique")
	huntCmd.Flags().BoolVar(&huntFlags.autoSubmit, "auto-submit", false, "Auto-submit validated findings")
	huntCmd.Flags().StringVar(&huntFlags.provider, "provider", "", "AI provider (anthropic, openai, ollama)")
	huntCmd.Flags().StringVar(&huntFlags.model, "model", "", "AI model")
	huntCmd.Flags().StringVar(&huntFlags.profile, "profile", "deep", "Scan profile (quick, normal, deep, api)")
	huntCmd.Flags().BoolVar(&huntFlags.jsonOutput, "json", false, "Output results as JSON")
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
		out, _ := json.MarshalIndent(roles, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

var modelsSetCmd = &cobra.Command{
	Use:   "set <role> <provider> <model>",
	Short: "Set the model for a role",
	Example: `  pry bounty models set orchestrator ollama qwen3.5:35b
  pry bounty models set critique ollama mistral-small3.2:latest
  pry bounty models set coder anthropic claude-sonnet-4-20250514`,
	Args: cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		role, provider, model := args[0], args[1], args[2]
		roles := bountyagent.LoadModelRoles()

		rc := bountyagent.RoleConfig{Provider: provider, Model: model}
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
		fmt.Fprintf(cmd.OutOrStdout(), "Set %s = %s/%s\n", role, provider, model)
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
}
