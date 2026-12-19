package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func osReleaseLabel() string {
	return runtime.GOOS + " " + runtime.GOARCH
}

func inferFormat(explicitFmt, outputPath string) string {
	if explicitFmt != "" {
		return explicitFmt
	}
	if outputPath != "" {
		lower := strings.ToLower(outputPath)
		if strings.HasSuffix(lower, ".json") {
			return "json"
		}
		if strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".markdown") {
			return "ai"
		}
	}
	return "text"
}

func isStdoutTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// reorderFlags allows positional target to appear before or after flags (e.g. `disk-space /Volumes/T7 --format ai`).
func reorderFlags(args []string) []string {
	valueFlags := map[string]bool{
		"f": true, "format": true,
		"o": true, "output": true,
		"top": true, "depth": true,
		"min-dir-mb": true, "min-file-mb": true,
		"stale-days": true, "dupe-min-mb": true,
		"workers": true,
	}
	var flags, positional []string
	sawTerminator := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			sawTerminator = true
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := arg[1:]
				if strings.HasPrefix(name, "-") {
					name = name[1:]
				}
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		positional = append(positional, arg)
	}
	if sawTerminator {
		flags = append(flags, "--")
	}
	return append(flags, positional...)
}

func writeOutputFile(outputPath, content string) (string, error) {
	cleanOut := filepath.Clean(outputPath)
	dir := filepath.Dir(cleanOut)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return cleanOut, fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(cleanOut, []byte(content), 0o644); err != nil {
		return cleanOut, fmt.Errorf("writing %s: %w", cleanOut, err)
	}
	return cleanOut, nil
}

func run(args []string) int {
	fs := flag.NewFlagSet("disk-space", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		listFlag       bool
		formatFlag     string
		outputPath     string
		topN           int
		maxDepth       int
		minDirMB       float64
		minFileMB      float64
		staleDays      int
		dupeMinMB      float64
		noDupes        bool
		noSystemChecks bool
		noColor        bool
		quiet          bool
		workers        int
	)

	fs.BoolVar(&listFlag, "list", false, "List mounted volumes and exit")
	fs.BoolVar(&listFlag, "l", false, "List mounted volumes and exit")
	fs.StringVar(&formatFlag, "format", "", "Output format: text, json, or ai")
	fs.StringVar(&formatFlag, "f", "", "Output format: text, json, or ai")
	fs.StringVar(&outputPath, "output", "", "Write report to file instead of stdout")
	fs.StringVar(&outputPath, "o", "", "Write report to file instead of stdout")
	fs.IntVar(&topN, "top", 20, "Number of largest files to report")
	fs.IntVar(&maxDepth, "depth", 4, "Max directory tree depth to display")
	fs.Float64Var(&minDirMB, "min-dir-mb", 50.0, "Minimum directory size in MB for tree branches")
	fs.Float64Var(&minFileMB, "min-file-mb", 50.0, "Minimum file/finding size in MB")
	fs.IntVar(&staleDays, "stale-days", 30, "Days since modification to mark build artifacts/files stale")
	fs.Float64Var(&dupeMinMB, "dupe-min-mb", 25.0, "Minimum file size in MB for SHA-256 duplicate detection")
	fs.BoolVar(&noDupes, "no-dupes", false, "Skip SHA-256 duplicate large-file detection")
	fs.BoolVar(&noSystemChecks, "no-system-checks", false, "Skip diskutil, tmutil, and docker system queries")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors in text output")
	fs.BoolVar(&quiet, "quiet", false, "Suppress file-output notices")
	fs.BoolVar(&quiet, "q", false, "Suppress file-output notices")
	fs.IntVar(&workers, "workers", min(runtime.GOMAXPROCS(0), 8), "Concurrent directory scan workers")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: disk-space [TARGET] [OPTIONS]\n\n")
		fmt.Fprintf(os.Stderr, "Analyze disk space usage on Macintosh HD (/), /Volumes/* mounted disks,\n")
		fmt.Fprintf(os.Stderr, "Linux mounts, or any directory, with text, JSON, and AI-ready Markdown output.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		fs.PrintDefaults()
	}

	reordered := reorderFlags(args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if formatFlag != "" && formatFlag != "text" && formatFlag != "json" && formatFlag != "ai" {
		fmt.Fprintf(os.Stderr, "error: invalid --format %q (expected text, json, or ai)\n", formatFlag)
		return 2
	}
	if topN < 0 || maxDepth < 0 || minDirMB < 0 || minFileMB < 0 || staleDays < 0 || dupeMinMB < 0 || workers < 1 {
		fmt.Fprintf(os.Stderr, "error: numeric options must be non-negative (and --workers >= 1)\n")
		return 2
	}

	fmtName := inferFormat(formatFlag, outputPath)
	useColor := fmtName == "text" && outputPath == "" && !noColor && os.Getenv("NO_COLOR") == "" && isStdoutTTY()

	if listFlag {
		vols := listVolumes(!noSystemChecks, "/Volumes")
		rendered, err := formatVolumesList(vols, fmtName, useColor)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if outputPath != "" {
			cleanOut, err := writeOutputFile(outputPath, rendered)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			if !quiet {
				fmt.Fprintf(os.Stderr, "Wrote volume list (%s) to %s\n", fmtName, cleanOut)
			}
		} else {
			fmt.Print(rendered)
		}
		return 0
	}

	rawTarget := ""
	if fs.NArg() > 1 {
		fmt.Fprintf(os.Stderr, "error: unexpected extra arguments: %v\n", fs.Args()[1:])
		return 2
	}
	if fs.NArg() == 1 {
		rawTarget = fs.Arg(0)
	}

	staleExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "stale-days" {
			staleExplicit = true
		}
	})

	cfg := ScanConfig{
		TopN:              topN,
		MaxDepth:          maxDepth,
		MinDirBytes:       int64(minDirMB * 1_000_000),
		MinFileBytes:      int64(minFileMB * 1_000_000),
		StaleDays:         staleDays,
		StaleDaysExplicit: staleExplicit,
		DupeMinBytes:      int64(dupeMinMB * 1_000_000),
		NoDupes:           noDupes,
		NoSystemChecks:    noSystemChecks,
		Quiet:             quiet,
		Workers:           workers,
	}

	target, err := resolveTarget(rawTarget, !cfg.NoSystemChecks, "/Volumes", runtime.GOOS == "darwin")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	homeDir, _ := os.UserHomeDir()
	if homeDir != "" {
		if rp, err := filepath.EvalSymlinks(homeDir); err == nil {
			homeDir = rp
		}
	}

	watchedSpecs := buildWatchedSpecs(target, homeDir)
	t0 := time.Now()
	scan := scanFilesystem(target, cfg, watchedSpecs, homeDir, t0)
	duration := time.Since(t0).Seconds()
	report := buildReport(target, cfg, scan, homeDir, duration, time.Now())

	var outputText string
	switch fmtName {
	case "json":
		outputText, err = formatJSON(report)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	case "ai":
		outputText = formatAI(report)
	default:
		outputText = formatText(report, useColor)
	}

	if outputPath != "" {
		cleanOut, err := writeOutputFile(outputPath, outputText)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if !cfg.Quiet {
			fmt.Fprintf(os.Stderr, "Wrote %s disk-space report to %s\nNext with AI: claude -p %s\n",
				fmtName, cleanOut, shellQuote("Analyze "+cleanOut+" and propose safe cleanup steps"))
		}
	} else {
		fmt.Print(outputText)
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
