package cmd

import (
	"strings"
	"testing"

	"github.com/loudmumble/pry/internal/automation"
)

// The example plan in 'pry automation --help' must be a plan pry accepts.
func TestAutomationHelpExampleIsValid(t *testing.T) {
	long := automationCmd.Long
	i := strings.Index(long, "  name:")
	if i < 0 {
		t.Fatal("no example plan in the help text")
	}
	// The plan is indented two spaces in the help text.
	plan := strings.ReplaceAll("\n"+long[i:], "\n  ", "\n")
	if _, err := automation.ParsePlan([]byte(plan)); err != nil {
		t.Fatalf("help example does not validate: %v", err)
	}
}
