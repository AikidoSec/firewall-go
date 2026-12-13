package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/AikidoSec/firewall-go/cmd/zen-go/internal/tui"
)

type instrumentOption struct {
	name         string
	description  string
	importPath   string // empty for locked/stdlib items
	goModulePath string // upstream module path used for go.mod detection; empty for locked items
	locked       bool
}

var (
	sourceOptions = []instrumentOption{
		{name: "gin", description: "Gin web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/gin-gonic/gin", goModulePath: "github.com/gin-gonic/gin"},
		{name: "chi", description: "Chi router", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/go-chi/chi.v5", goModulePath: "github.com/go-chi/chi/v5"},
		{name: "echo/v4", description: "Echo v4 web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/labstack/echo.v4", goModulePath: "github.com/labstack/echo/v4"},
		{name: "echo/v5", description: "Echo v5 web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/labstack/echo.v5", goModulePath: "github.com/labstack/echo/v5"},
		{name: "fiber/v2", description: "Fiber web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/gofiber/fiber.v2", goModulePath: "github.com/gofiber/fiber/v2"},
		{name: "fiber/v3", description: "Fiber v3 web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/gofiber/fiber.v3", goModulePath: "github.com/gofiber/fiber/v3"},
		{name: "goframe/v2", description: "GoFrame web framework", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sources/gogf/gf.v2", goModulePath: "github.com/gogf/gf/v2"},
		{name: "net/http", description: "Standard library (always included)", locked: true},
	}

	sinkOptions = []instrumentOption{
		{name: "pgx", description: "PostgreSQL via pgx/v5", importPath: "github.com/AikidoSec/firewall-go/instrumentation/sinks/jackc/pgx.v5", goModulePath: "github.com/jackc/pgx/v5"},
		{name: "os", description: "File system operations (always included)", locked: true},
		{name: "os/exec", description: "Command execution (always included)", locked: true},
		{name: "path", description: "Path traversal protection (always included)", locked: true},
		{name: "path/filepath", description: "Filepath traversal protection (always included)", locked: true},
		{name: "database/sql", description: "SQL databases (always included)", locked: true},
		{name: "net/http", description: "Outbound HTTP (always included)", locked: true},
	}
)

// availableMap returns a name->importPath map for non-locked options
func availableMap(options []instrumentOption) map[string]string {
	m := make(map[string]string)
	for _, opt := range options {
		if !opt.locked {
			m[opt.name] = opt.importPath
		}
	}
	return m
}

var (
	availableSources = availableMap(sourceOptions)
	availableSinks   = availableMap(sinkOptions)
)

type initConfig struct {
	sources []string
	sinks   []string
}

func generateToolsFile(config initConfig) string {
	var sb strings.Builder

	sb.WriteString(`// This file was created by 'zen-go init', and is used to ensure the
// go.mod file contains the necessary entries for repeatable builds.

package main

import (
	// Ensures Aikido Zen instrumentation is present in go.mod
	// Do not remove this unless you want to stop using Aikido.
	_ "github.com/AikidoSec/firewall-go/instrumentation"
`)

	// Add sources
	if len(config.sources) > 0 {
		sb.WriteString("\n	// Aikido Zen: Sources\n")
		for _, source := range config.sources {
			if pkgPath, ok := availableSources[source]; ok {
				fmt.Fprintf(&sb, "	_ %q\n", pkgPath)
			}
		}
	}

	// Add sinks
	if len(config.sinks) > 0 {
		sb.WriteString("\n	// Aikido Zen: Sinks\n")
		for _, sink := range config.sinks {
			if pkgPath, ok := availableSinks[sink]; ok {
				fmt.Fprintf(&sb, "	_ %q\n", pkgPath)
			}
		}
	}

	sb.WriteString(")\n")

	return sb.String()
}

func parseAndValidateList(flagValue string, available map[string]string, itemType string) ([]string, error) {
	if flagValue == "" {
		return []string{}, nil
	}

	// Split by comma and trim whitespace
	items := strings.Split(flagValue, ",")
	result := make([]string, 0, len(items))
	invalid := []string{}

	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}

		if _, ok := available[item]; !ok {
			invalid = append(invalid, item)
		} else {
			result = append(result, item)
		}
	}

	if len(invalid) > 0 {
		availableList := make([]string, 0, len(available))
		for key := range available {
			availableList = append(availableList, key)
		}
		sort.Strings(availableList)

		return nil, fmt.Errorf("invalid %s(s): %s\nAvailable %ss: %s",
			itemType,
			strings.Join(invalid, ", "),
			itemType,
			strings.Join(availableList, ", "),
		)
	}

	return result, nil
}

//nolint:gocognit // Existing complexity.
func initCommand(stdout io.Writer, force, auto bool, sourcesFlag string, sourcesSet bool, sinksFlag string, sinksSet bool) error {
	filename := "zen.tool.go"

	// Check if file already exists
	if !force {
		if _, err := os.Stat(filename); err == nil {
			fmt.Fprintf(stdout, "⚠️  %s already exists\n", filename)
			fmt.Fprintln(stdout, "   Run with --force to overwrite, or delete the file first.")
			return nil
		}
	}

	// Detect installed instrumentation targets from go.mod.
	// Under --auto, any go.mod failure is fatal — the user explicitly delegated
	// selection to go.mod. Otherwise we log and fall back to empty detection.
	requires, modErr := loadProjectGoMod()
	if modErr != nil {
		if auto {
			return fmt.Errorf("--auto requires a readable go.mod: %w", modErr)
		}
		fmt.Fprintf(stdout, "⚠️  Skipping go.mod detection: %v\n", modErr)
	}
	detectedSources := detectInstalledOptions(sourceOptions, requires)
	detectedSinks := detectInstalledOptions(sinkOptions, requires)

	var selectedSources, selectedSinks []string
	var err error

	// Handle sources: explicit flag > auto > interactive prompt
	switch {
	case sourcesSet:
		selectedSources, err = parseAndValidateList(sourcesFlag, availableSources, "source")
		if err != nil {
			return err
		}
		if len(selectedSources) == 0 && sourcesFlag == "" {
			fmt.Fprintln(stdout, "No sources selected (empty argument provided)")
		}
	case auto:
		selectedSources = detectedSources
	default:
		selectedSources, err = promptForSources(detectedSources)
		if err != nil {
			return fmt.Errorf("source selection cancelled or failed: %w", err)
		}
	}

	// Handle sinks: explicit flag > auto > interactive prompt
	switch {
	case sinksSet:
		selectedSinks, err = parseAndValidateList(sinksFlag, availableSinks, "sink")
		if err != nil {
			return err
		}
		if len(selectedSinks) == 0 && sinksFlag == "" {
			fmt.Fprintln(stdout, "No sinks selected (empty argument provided)")
		}
	case auto:
		selectedSinks = detectedSinks
	default:
		selectedSinks, err = promptForSinks(detectedSinks)
		if err != nil {
			return fmt.Errorf("sink selection cancelled or failed: %w", err)
		}
	}

	// Sort for consistent output
	sort.Strings(selectedSources)
	sort.Strings(selectedSinks)

	config := initConfig{
		sources: selectedSources,
		sinks:   selectedSinks,
	}

	content := generateToolsFile(config)

	// Create the file
	// #nosec G306 - 0644 permissions are appropriate for a non-sensitive source file that will be committed to version control
	if err := os.WriteFile(filename, []byte(content), 0o644); err != nil {
		return fmt.Errorf("failed to create %s: %w", filename, err)
	}

	absPath, _ := filepath.Abs(filename)
	fmt.Fprintf(stdout, "✓ Created %s\n", filename)
	fmt.Fprintf(stdout, "  %s\n\n", absPath)

	if gomodPath, toolErr := addZenGoTool(); toolErr != nil {
		fmt.Fprintf(stdout, "⚠️  Could not add tool directive to go.mod: %v\n\n", toolErr)
	} else {
		fmt.Fprintf(stdout, "✓ Added zen-go tool directive to %s\n\n", gomodPath)
	}

	if len(selectedSources) > 0 {
		fmt.Fprintf(stdout, "  Sources: %s\n", strings.Join(selectedSources, ", "))
	}
	if len(selectedSinks) > 0 {
		fmt.Fprintf(stdout, "  Sinks: %s\n", strings.Join(selectedSinks, ", "))
	}

	if len(selectedSources) == 0 && len(selectedSinks) == 0 {
		fmt.Fprintln(stdout, "  No additional instrumentation selected")
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Next steps:")
	fmt.Fprintln(stdout, "  1. Run 'go mod tidy' to download dependencies including zen-go")
	fmt.Fprintln(stdout, "  2. Build with 'go tool zen-go go build ./...' to enable instrumentation")

	return nil
}

func toSelectItems(options []instrumentOption, preselected []string) []tui.SelectItem {
	preset := make(map[string]struct{}, len(preselected))
	for _, name := range preselected {
		preset[name] = struct{}{}
	}
	items := make([]tui.SelectItem, len(options))
	for i, opt := range options {
		_, detected := preset[opt.name]
		items[i] = tui.SelectItem{
			Name:        opt.name,
			Description: opt.description,
			Locked:      opt.locked,
			Selected:    detected,
			Detected:    detected,
		}
	}
	return items
}

func promptForSources(preselected []string) ([]string, error) {
	return tui.RunMultiSelect(
		"Sources",
		"Entry points for incoming requests (web frameworks)",
		toSelectItems(sourceOptions, preselected),
	)
}

func promptForSinks(preselected []string) ([]string, error) {
	return tui.RunMultiSelect(
		"Sinks",
		"Operations that need protection & monitoring (database, file system, etc.)",
		toSelectItems(sinkOptions, preselected),
	)
}
