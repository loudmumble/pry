package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/notebook"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/tracker"
	"github.com/spf13/cobra"
)

func getNotebook() (*notebook.Notebook, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(home, ".pry", "notebook.db")
	os.MkdirAll(filepath.Dir(dbPath), 0700)
	return notebook.Open(dbPath)
}

var notebookCmd = &cobra.Command{
	Use:   "notebook",
	Short: "Engagement notebook — markdown notes with finding/request linking",
	Long:  `Manage pentest engagement notes with tags, finding references, and search.`,
}

var notebookListCmd = &cobra.Command{
	Use:   "list [--tag TAG]",
	Short: "List notes",
	RunE: func(cmd *cobra.Command, args []string) error {
		nb, err := getNotebook()
		if err != nil {
			return err
		}
		defer nb.Close()

		tag, _ := cmd.Flags().GetString("tag")
		notes, err := nb.List(tag)
		if err != nil {
			return err
		}

		if len(notes) == 0 {
			fmt.Println("No notes found.")
			return nil
		}

		for _, n := range notes {
			tags := ""
			if len(n.Tags) > 0 {
				tags = " [" + strings.Join(n.Tags, ", ") + "]"
			}
			fmt.Printf("  %s  %s%s  (%s)\n", n.ID, n.Title, tags, n.UpdatedAt.Format(time.RFC3339))
		}
		return nil
	},
}

var notebookAddCmd = &cobra.Command{
	Use:   "add --title TITLE [--content CONTENT] [--tags TAG1,TAG2] [--finding-ref ID] [--request-ref ID]",
	Short: "Add a note",
	RunE: func(cmd *cobra.Command, args []string) error {
		nb, err := getNotebook()
		if err != nil {
			return err
		}
		defer nb.Close()

		title, _ := cmd.Flags().GetString("title")
		content, _ := cmd.Flags().GetString("content")
		tagsStr, _ := cmd.Flags().GetString("tags")
		findingRef, _ := cmd.Flags().GetString("finding-ref")
		requestRef, _ := cmd.Flags().GetString("request-ref")

		if title == "" {
			return fmt.Errorf("--title is required")
		}

		var tags []string
		if tagsStr != "" {
			tags = strings.Split(tagsStr, ",")
		}

		if err := checkNoteRefs(findingRef, requestRef); err != nil {
			return err
		}

		note := notebook.Note{
			Title:      title,
			Content:    content,
			Tags:       tags,
			FindingRef: findingRef,
			RequestRef: requestRef,
		}

		id, err := nb.Create(note)
		if err != nil {
			return err
		}
		fmt.Printf("Note created: %s\n", id)
		return nil
	},
}

var notebookViewCmd = &cobra.Command{
	Use:   "view <id>",
	Short: "View a note",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		nb, err := getNotebook()
		if err != nil {
			return err
		}
		defer nb.Close()

		note, err := nb.Get(args[0])
		if err != nil {
			return err
		}

		fmt.Printf("# %s\n\n", note.Title)
		if len(note.Tags) > 0 {
			fmt.Printf("Tags: %s\n", strings.Join(note.Tags, ", "))
		}
		if note.FindingRef != "" {
			fmt.Printf("Finding: %s\n", note.FindingRef)
		}
		if note.RequestRef != "" {
			fmt.Printf("Request: %s\n", note.RequestRef)
		}
		fmt.Printf("Created: %s  Updated: %s\n\n", note.CreatedAt.Format(time.RFC3339), note.UpdatedAt.Format(time.RFC3339))
		fmt.Println(note.Content)
		return nil
	},
}

var notebookSearchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Search notes",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		nb, err := getNotebook()
		if err != nil {
			return err
		}
		defer nb.Close()

		notes, err := nb.Search(args[0])
		if err != nil {
			return err
		}

		if len(notes) == 0 {
			fmt.Println("No notes found.")
			return nil
		}

		for _, n := range notes {
			fmt.Printf("  %s  %s\n", n.ID, n.Title)
		}
		return nil
	},
}

var notebookExportCmd = &cobra.Command{
	Use:   "export [--json]",
	Short: "Export all notes as markdown or JSON",
	RunE: func(cmd *cobra.Command, args []string) error {
		nb, err := getNotebook()
		if err != nil {
			return err
		}
		defer nb.Close()

		jsonFlag, _ := cmd.Flags().GetBool("json")
		if jsonFlag {
			notes, err := nb.List("")
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			return enc.Encode(notes)
		}

		md, err := nb.ExportMarkdown()
		if err != nil {
			return err
		}
		fmt.Print(md)
		return nil
	},
}

func init() {
	notebookListCmd.Flags().String("tag", "", "Filter by tag")
	notebookAddCmd.Flags().String("title", "", "Note title (required)")
	notebookAddCmd.Flags().String("content", "", "Note content (markdown)")
	notebookAddCmd.Flags().String("tags", "", "Comma-separated tags")
	notebookAddCmd.Flags().String("finding-ref", "", "Link to finding ID")
	notebookAddCmd.Flags().String("request-ref", "", "Link to request history ID")
	notebookExportCmd.Flags().Bool("json", false, "Export as JSON instead of markdown")

	notebookCmd.AddCommand(notebookListCmd, notebookAddCmd, notebookViewCmd, notebookSearchCmd, notebookExportCmd)
	rootCmd.AddCommand(notebookCmd)
}

// checkNoteRefs makes sure a note links to a tracker issue and a history
// request that exist, so the link can be followed later.
func checkNoteRefs(findingRef, requestRef string) error {
	if requestRef != "" {
		db, err := proxy.OpenHistoryDB()
		if err != nil {
			return fmt.Errorf("checking --request-ref: %w", err)
		}
		defer db.Close()
		if e, err := db.GetEntryByID(requestRef); err != nil || e == nil {
			return fmt.Errorf("--request-ref %q: no such request in proxy history (see 'pry history')", requestRef)
		}
	}
	if findingRef != "" {
		tr, err := tracker.OpenTracker(defaultTrackerDB())
		if err != nil {
			return fmt.Errorf("checking --finding-ref: %w", err)
		}
		defer tr.Close()
		if iss, err := tr.GetIssue(findingRef); err != nil || iss == nil {
			return fmt.Errorf("--finding-ref %q: no such issue in the tracker (see 'pry tracker list')", findingRef)
		}
	}
	return nil
}
