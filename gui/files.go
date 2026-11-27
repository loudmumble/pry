package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// maxImportBytes bounds files read into the UI for import.
const maxImportBytes = 64 << 20

// ImportedFile is a text file chosen by the user.
type ImportedFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// SaveTextFile asks where to save and writes content there. It returns the
// chosen path, or "" when the dialog was cancelled.
func (a *App) SaveTextFile(defaultName, content string) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save",
		DefaultFilename: defaultName,
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	return path, nil
}

// OpenTextFile asks for a file and returns its content. Name is "" when the
// dialog was cancelled.
func (a *App) OpenTextFile(title string) (ImportedFile, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: "HAR, Postman, OpenAPI (*.har, *.json)", Pattern: "*.har;*.json"},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || path == "" {
		return ImportedFile{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return ImportedFile{}, err
	}
	if info.Size() > maxImportBytes {
		return ImportedFile{}, fmt.Errorf("%s is %d MB; the import limit is %d MB", filepath.Base(path), info.Size()>>20, maxImportBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ImportedFile{}, err
	}
	return ImportedFile{Name: filepath.Base(path), Content: string(data)}, nil
}
