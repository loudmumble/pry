package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/loudmumble/pry/internal/dom"
	"github.com/spf13/cobra"
)

var domInputFile string
var domPayload string
var domPosition string
var domRuleType string
var domURL string
var domListPresets bool
var domSelector string

var domInjectCmd = &cobra.Command{
	Use:   "dom-inject",
	Short: "Inject payloads into HTML content",
	Long:  "Apply DOM manipulation rules to HTML content. Supports script injection, form hijacking, CSS injection, and element replacement.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if domListPresets {
			presets := dom.GetPresets()
			output, _ := json.MarshalIndent(presets, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(output))
			return nil
		}

		if domInputFile == "" {
			return fmt.Errorf("--file is required (HTML input file)")
		}

		data, err := os.ReadFile(domInputFile)
		if err != nil {
			return fmt.Errorf("failed to read HTML file: %w", err)
		}

		htmlContent := string(data)

		if domPayload == "" {
			return fmt.Errorf("--payload is required")
		}

		ruleType := dom.RuleType(domRuleType)
		switch ruleType {
		case dom.RuleInjectScript, dom.RuleModifyForm, dom.RuleInjectCSS, dom.RuleReplaceElement:
		default:
			return fmt.Errorf("invalid --type %q: use inject_script, modify_form, inject_css or replace_element", domRuleType)
		}
		position := dom.Position(domPosition)
		switch position {
		case dom.PositionHead, dom.PositionStart, dom.PositionBody, dom.PositionAppend:
		default:
			return fmt.Errorf("invalid --position %q: use head, start, body or append", domPosition)
		}
		if ruleType == dom.RuleReplaceElement && domSelector == "" {
			return fmt.Errorf("--selector is required with --type replace_element (#id, .class or a tag name)")
		}

		rule := dom.Rule{
			Name:        "cli-injection",
			RuleType:    ruleType,
			Action:      dom.ActionInject,
			Payload:     domPayload,
			Position:    position,
			CSSSelector: domSelector,
			Enabled:     true,
		}

		if ruleType == dom.RuleModifyForm {
			rule.Action = dom.ActionReplaceAction
		}

		result := dom.ApplyRules(htmlContent, domURL, []dom.Rule{rule})
		if len(result.Modifications) == 0 {
			return fmt.Errorf("the rule changed nothing: no %s found in %s", map[dom.RuleType]string{
				dom.RuleInjectScript:   "<head> or <body> to inject into",
				dom.RuleModifyForm:     "<form>",
				dom.RuleInjectCSS:      "</head>",
				dom.RuleReplaceElement: "element matching " + domSelector,
			}[ruleType], domInputFile)
		}

		output, _ := json.MarshalIndent(map[string]interface{}{
			"modifications": result.Modifications,
			"html_length":   len(result.HTML),
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		fmt.Fprintln(cmd.OutOrStdout(), "---")
		fmt.Fprintln(cmd.OutOrStdout(), result.HTML)
		return nil
	},
}

func init() {
	domInjectCmd.Flags().StringVarP(&domInputFile, "file", "f", "", "HTML input file")
	domInjectCmd.Flags().StringVar(&domPayload, "payload", "", "Injection payload")
	domInjectCmd.Flags().StringVar(&domPosition, "position", "body", "Injection position (head, start, body, append)")
	domInjectCmd.Flags().StringVar(&domRuleType, "type", "inject_script", "Rule type (inject_script, modify_form, inject_css, replace_element)")
	domInjectCmd.Flags().StringVar(&domSelector, "selector", "", "Element to replace with --type replace_element (#id, .class or tag)")
	domInjectCmd.Flags().StringVar(&domURL, "url", "", "Target URL for scope filtering")
	domInjectCmd.Flags().BoolVar(&domListPresets, "presets", false, "List available presets")
	rootCmd.AddCommand(domInjectCmd)
}
