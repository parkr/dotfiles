package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

func styleText(s, code string, useColor bool) string {
	if !useColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func progressBar(percent float64, width int) string {
	clamped := math.Max(0, math.Min(100, percent))
	filled := int(math.Round((clamped / 100.0) * float64(width)))
	return "[" + strings.Repeat("#", filled) + strings.Repeat("-", width-filled) + "]"
}

func formatVolumesList(vols []VolumeListing, fmtName string, useColor bool) (string, error) {
	switch fmtName {
	case "json":
		b, err := json.MarshalIndent(map[string]any{"volumes": vols}, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	case "ai":
		var lines []string
		lines = append(lines,
			"# Available Mounted Volumes",
			"",
			"| Name | Kind | Mount Point | Filesystem | Used | Free | Total | Used % |",
			"| --- | --- | --- | --- | ---: | ---: | ---: | ---: |",
		)
		for _, v := range vols {
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | `%s` | %s | %s | %s | %s | %.1f%% |",
				v.Name, v.Kind, v.MountPoint, v.Filesystem,
				v.UsedHuman, v.FreeHuman, v.TotalHuman, v.UsedPercent,
			))
		}
		return strings.Join(lines, "\n") + "\n", nil
	default:
		var lines []string
		lines = append(lines, styleText("Mounted Volumes", "1;36", useColor), "")
		if len(vols) == 0 {
			lines = append(lines, "  No mounted volumes detected.")
			return strings.Join(lines, "\n") + "\n", nil
		}
		for _, v := range vols {
			lines = append(lines, fmt.Sprintf(
				"  %s %-10s %s (%s)",
				styleText(v.Name, "1", useColor), "["+v.Kind+"]", v.MountPoint, v.Filesystem,
			))
			lines = append(lines, fmt.Sprintf(
				"    %s %.1f%% used  (%s used / %s free / %s total)",
				progressBar(v.UsedPercent, 24), v.UsedPercent, v.UsedHuman, v.FreeHuman, v.TotalHuman,
			))
		}
		lines = append(lines, "", "Run `disk-space <mount_point_or_name>` to analyze a volume.")
		return strings.Join(lines, "\n") + "\n", nil
	}
}

func renderTreeLines(node *TreeNode, prefix string, isLast, isRoot, aiMode, useColor bool, lines *[]string) {
	if node == nil {
		return
	}
	var tags []string
	if node.IsPackage {
		tags = append(tags, "bundle")
	}
	if node.Unclassified {
		tags = append(tags, "unclassified")
	}
	tagStr := ""
	if len(tags) > 0 {
		tagStr = " [" + strings.Join(tags, " ") + "]"
	}

	var label string
	if aiMode {
		label = fmt.Sprintf("%s: %s (%.1f%%, %d files)%s", node.Name, node.SizeHuman, node.PercentOfScanned, node.FileCount, tagStr)
	} else {
		label = fmt.Sprintf("%s  %s (%.1f%%, %d files)%s", node.Name, node.SizeHuman, node.PercentOfScanned, node.FileCount, tagStr)
	}

	if isRoot {
		if aiMode {
			*lines = append(*lines, label)
		} else {
			*lines = append(*lines, "  "+styleText(label, "1", useColor))
		}
	} else {
		branch := "|-- "
		if isLast {
			branch = "`-- "
		}
		indent := ""
		if !aiMode {
			indent = "  "
		}
		*lines = append(*lines, indent+prefix+branch+label)
	}

	childPrefix := ""
	if !isRoot {
		if isLast {
			childPrefix = prefix + "    "
		} else {
			childPrefix = prefix + "|   "
		}
	}
	hasOther := len(node.Children) > 0 && node.OtherBytes > 0
	totalItems := len(node.Children)
	if hasOther {
		totalItems++
	}
	for idx, c := range node.Children {
		renderTreeLines(c, childPrefix, idx == totalItems-1, false, aiMode, useColor, lines)
	}
	if hasOther {
		if aiMode {
			*lines = append(*lines, fmt.Sprintf("%s`-- (other/direct): %s (%d files)", childPrefix, node.OtherHuman, node.OtherCount))
		} else {
			*lines = append(*lines, fmt.Sprintf("  %s`-- (other / direct files)  %s (%d files)", childPrefix, node.OtherHuman, node.OtherCount))
		}
	}
}

func formatJSON(report *Report) (string, error) {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func formatText(report *Report, useColor bool) string {
	vol := report.Volume
	hints := report.AIAnalysisHints
	var lines []string

	lines = append(lines, styleText(fmt.Sprintf("Disk Space Report: %s (%s)", vol.Name, vol.ScanPath), "1;36", useColor))
	meta := []string{"Kind: " + vol.Kind, "FS: " + vol.Filesystem}
	if vol.MacOSVersion != "" {
		meta = append(meta, "macOS: "+vol.MacOSVersion)
	}
	meta = append(meta, fmt.Sprintf("Scanned: %d files, %d dirs in %.2fs", vol.FilesScanned, vol.DirsScanned, report.ScanDurationSeconds))
	lines = append(lines, "  "+strings.Join(meta, " | "), "")

	lines = append(lines, styleText("Storage Overview", "1;34", useColor))
	pColor := "1;32"
	if hints.DiskPressure == "critical" || hints.DiskPressure == "high" {
		pColor = "1;31"
	} else if hints.DiskPressure == "moderate" {
		pColor = "1;33"
	}
	pLabel := fmt.Sprintf("%.1f%% used (%s)", vol.UsedPercent, hints.DiskPressure)
	lines = append(lines, fmt.Sprintf("  %s %s", progressBar(vol.UsedPercent, 24), styleText(pLabel, pColor, useColor)))
	capLine := fmt.Sprintf("  Total: %s  |  Used: %s  |  Free: %s", vol.TotalHuman, vol.UsedHuman, vol.FreeHuman)
	if vol.PurgeableBytes != nil {
		capLine += "  |  Purgeable: " + vol.PurgeableHuman
	}
	lines = append(lines, capLine)
	lines = append(lines, fmt.Sprintf("  Scanned local footprint: %s physical (%s logical)", vol.ScannedAllocatedHuman, vol.ScannedLogicalHuman))
	if vol.DatalessFilesCount > 0 {
		lines = append(lines, fmt.Sprintf("  Cloud-evicted (dataless) files excluded: %d files (%s logical, 0 B local)", vol.DatalessFilesCount, vol.DatalessLogicalHuman))
	}
	if vol.HardlinksDeduped > 0 {
		lines = append(lines, fmt.Sprintf("  Hardlinks deduplicated: %d (avoided %s double-count)", vol.HardlinksDeduped, formatBytes(vol.HardlinkSavedBytes)))
	}
	if vol.APFS != nil {
		a := vol.APFS
		lines = append(lines, fmt.Sprintf("  APFS Container (%s): %s ceiling, %s free, %s sibling volumes", a.ContainerRef, a.ContainerSizeHuman, a.ContainerFreeHuman, a.SiblingVolumesHuman))
		if len(a.Snapshots) > 0 {
			lines = append(lines, fmt.Sprintf("  APFS Snapshots: %d total (%d Time Machine, %d sealed OS)", len(a.Snapshots), len(a.TimeMachineSnapshots), len(a.OSUpdateSnapshots)))
		}
	}
	if vol.UnaccountedBytes > 0 {
		lines = append(lines, "  Unaccounted used space: "+vol.UnaccountedHuman)
	} else if vol.CloneOrCompressionOverlap > 0 {
		lines = append(lines, "  APFS clone/compression block sharing: "+vol.CloneOrCompressionOverlapHuman)
	}
	lines = append(lines, "")

	lines = append(lines, styleText("Cleanup & Storage Findings", "1;34", useColor))
	lines = append(lines, fmt.Sprintf(
		"  Verified Reclaimable: %s  |  Needs Review / Partial Observed: %s",
		styleText(hints.VerifiedReclaimableHuman, "32", useColor),
		styleText(hints.ReviewObservedHuman, "33", useColor),
	))
	if len(report.Findings) == 0 {
		lines = append(lines, "  No findings exceeded the reporting threshold.")
	} else {
		for idx, f := range report.Findings {
			sColor := "33"
			if f.ReclaimScope == ScopeFull {
				sColor = "32"
			}
			tag := styleText("["+strings.ToUpper(f.ReclaimScope)+"]", sColor, useColor)
			sizeStr := f.ObservedHuman + " observed"
			if f.ReclaimableBytes != nil {
				if *f.ReclaimableBytes < f.ObservedBytes {
					sizeStr = fmt.Sprintf("%s reclaimable of %s observed", f.ReclaimableHuman, f.ObservedHuman)
				} else {
					sizeStr = f.ReclaimableHuman + " reclaimable"
				}
			}
			lines = append(lines, fmt.Sprintf("  %2d. %s %s -- %s (%d items)", idx+1, tag, styleText(f.Title, "1", useColor), sizeStr, f.ItemCount))
			lines = append(lines, "      "+f.Detail)
			for i := 0; i < len(f.Paths) && i < 3; i++ {
				p := f.Paths[i]
				staleTag := ""
				if p.Stale {
					staleTag = " [stale]"
				}
				lines = append(lines, fmt.Sprintf("      - %s (%s%s)", p.Path, p.SizeHuman, staleTag))
			}
			if len(f.Paths) > 3 {
				lines = append(lines, fmt.Sprintf("      ... and %d more", len(f.Paths)-3))
			}
			if f.InspectCommand != "" {
				lines = append(lines, "      Inspect: "+f.InspectCommand)
			}
			if f.CleanupCommand != "" {
				lines = append(lines, "      Clean:   "+f.CleanupCommand)
			}
		}
	}
	lines = append(lines, "")

	lines = append(lines, styleText("Directory Space Tree", "1;34", useColor))
	renderTreeLines(report.SpaceTree, "", true, true, false, useColor, &lines)
	lines = append(lines, "")

	if len(report.LargestFiles) > 0 {
		lines = append(lines, styleText(fmt.Sprintf("Largest Files (top %d)", len(report.LargestFiles)), "1;34", useColor))
		for _, f := range report.LargestFiles {
			sparseTag := ""
			if f.IsSparse {
				sparseTag = " [sparse]"
			}
			lines = append(lines, fmt.Sprintf("  %10s  %s (%4dd)  %s%s", f.AllocatedHuman, f.MtimeISO, f.AgeDays, f.Path, sparseTag))
		}
		lines = append(lines, "")
	}

	lines = append(lines, styleText("File Categories", "1;34", useColor))
	for _, c := range report.FileCategories {
		lines = append(lines, fmt.Sprintf("  %-15s %10s (%5.1f%%)  %9d files", c.Category, c.AllocatedHuman, c.PercentOfScanned, c.FileCount))
	}
	lines = append(lines, "")

	lines = append(lines, styleText("File Age Distribution", "1;34", useColor))
	for _, a := range report.AgeDistribution {
		lines = append(lines, fmt.Sprintf("  %-15s %10s (%5.1f%%)  %9d files", a.Label, a.AllocatedHuman, a.PercentOfScanned, a.FileCount))
	}
	lines = append(lines, "")

	if len(report.DuplicateGroups) > 0 {
		hasEstimated := false
		for _, g := range report.DuplicateGroups {
			if g.SavingsEstimated || g.ReclaimableBytes == nil {
				hasEstimated = true
				break
			}
		}
		heading := "Verified Duplicate Large Files"
		if hasEstimated {
			heading = "Duplicate Large Files (Estimated — CoW/Unverified FS)"
		}
		lines = append(lines, styleText(heading, "1;34", useColor))
		for _, g := range report.DuplicateGroups {
			shortHash := g.SHA256[:min(12, len(g.SHA256))]
			if g.SavingsEstimated || g.ReclaimableBytes == nil {
				lines = append(lines, fmt.Sprintf("  up to %s estimated (%dx %s, sha256:%s; clones may share blocks)", g.EstimatedSavingsHuman, g.Count, g.FileSizeHuman, shortHash))
			} else {
				lines = append(lines, fmt.Sprintf("  %s reclaimable (%dx %s, sha256:%s)", g.ReclaimableHuman, g.Count, g.FileSizeHuman, shortHash))
			}
			for _, dp := range g.Paths {
				lines = append(lines, "    - "+dp)
			}
		}
		lines = append(lines, "")
	}

	iss := report.AccessIssues
	if iss.PermissionDeniedCount > 0 || iss.OtherErrorCount > 0 || len(hints.UnaccountedSpaceDiagnosis) > 0 {
		lines = append(lines, styleText("Diagnostics & Visibility Notes", "1;34", useColor))
		if iss.PermissionDeniedCount > 0 {
			sample := iss.SamplePaths
			if len(sample) > 5 {
				sample = sample[:5]
			}
			lines = append(lines, fmt.Sprintf("  Permission denied on %d path(s) (sample: %s)", iss.PermissionDeniedCount, strings.Join(sample, ", ")))
		}
		if iss.OtherErrorCount > 0 {
			lines = append(lines, fmt.Sprintf("  Other stat/read errors: %d", iss.OtherErrorCount))
		}
		for _, d := range hints.UnaccountedSpaceDiagnosis {
			lines = append(lines, "  - "+d)
		}
		lines = append(lines, "")
	}

	lines = append(lines, styleText("AI Agent Analysis (claude / agy)", "1;34", useColor))
	targetArg := ""
	if vol.TargetInput != "/" && vol.TargetInput != "" {
		targetArg = " " + shellQuote(vol.TargetInput)
	}
	lines = append(lines,
		fmt.Sprintf(`  disk-space%s --format ai | claude -p "Identify top savings and safe cleanup steps"`, targetArg),
		fmt.Sprintf("  disk-space%s --format json -o disk-report.json", targetArg),
	)
	return strings.Join(lines, "\n") + "\n"
}

func formatAI(report *Report) string {
	vol := report.Volume
	hints := report.AIAnalysisHints
	var lines []string

	lines = append(lines,
		fmt.Sprintf("# Disk Space Analysis Report: %s (`%s`)", vol.Name, vol.ScanPath),
		"",
		fmt.Sprintf("- **Generated**: %s | **Host**: `%s` (%s) | **Scan Duration**: %.2fs", report.GeneratedAt, report.Hostname, report.OS, report.ScanDurationSeconds),
		fmt.Sprintf("- **Schema Version**: `%s` | **Units**: Decimal SI (1 GB = 1,000,000,000 B); exact byte counts provided", report.SchemaVersion),
		"",
		"## Volume & Pressure Summary",
		"",
		"| Metric | Value | Exact Bytes |",
		"| --- | --- | ---: |",
		fmt.Sprintf("| Target / Kind | `%s` (%s) | - |", vol.ScanPath, vol.Kind),
		fmt.Sprintf("| Filesystem / Device | %s (`%s`) | - |", vol.Filesystem, vol.Device),
		fmt.Sprintf("| Disk Pressure | **%s** (%.1f%% used) | - |", hints.DiskPressure, vol.UsedPercent),
		fmt.Sprintf("| Volume Total | %s | %d |", vol.TotalHuman, vol.TotalBytes),
		fmt.Sprintf("| Volume Used | %s | %d |", vol.UsedHuman, vol.UsedBytes),
		fmt.Sprintf("| Volume Free | %s | %d |", vol.FreeHuman, vol.FreeBytes),
	)
	if vol.PurgeableBytes != nil {
		lines = append(lines, fmt.Sprintf("| macOS Purgeable | %s | %d |", vol.PurgeableHuman, *vol.PurgeableBytes))
	}
	lines = append(lines,
		fmt.Sprintf("| Scanned Physical Footprint | %s (%d files, %d dirs) | %d |", vol.ScannedAllocatedHuman, vol.FilesScanned, vol.DirsScanned, vol.ScannedAllocatedBytes),
		fmt.Sprintf("| Scanned Logical Size | %s | %d |", vol.ScannedLogicalHuman, vol.ScannedLogicalBytes),
		fmt.Sprintf("| Verified Reclaimable Total | %s | %d |", hints.VerifiedReclaimableHuman, hints.VerifiedReclaimableBytes),
		fmt.Sprintf("| Review / Partial Observed | %s | %d |", hints.ReviewObservedHuman, hints.ReviewObservedBytes),
	)
	if vol.UnaccountedBytes > 0 {
		lines = append(lines, fmt.Sprintf("| Unaccounted Used Space | %s | %d |", vol.UnaccountedHuman, vol.UnaccountedBytes))
	}
	if vol.CloneOrCompressionOverlap > 0 {
		lines = append(lines, fmt.Sprintf("| APFS Clone/Compression Overlap | %s | %d |", vol.CloneOrCompressionOverlapHuman, vol.CloneOrCompressionOverlap))
	}
	lines = append(lines, "")

	if vol.APFS != nil {
		a := vol.APFS
		lines = append(lines,
			"### APFS Container & Snapshots",
			fmt.Sprintf("- Container `%s`: %s ceiling, %s free, sibling volumes %s", a.ContainerRef, a.ContainerSizeHuman, a.ContainerFreeHuman, a.SiblingVolumesHuman),
		)
		for _, av := range a.Volumes {
			roles := "none"
			if len(av.Roles) > 0 {
				roles = strings.Join(av.Roles, ", ")
			}
			lines = append(lines, fmt.Sprintf("  - `%s` (%s, roles: %s): %s", av.DeviceID, av.Name, roles, av.CapacityInUseHuman))
		}
		if len(a.Snapshots) > 0 {
			lines = append(lines, fmt.Sprintf("- Snapshots: %d Time Machine, %d OS update (do not delete)", len(a.TimeMachineSnapshots), len(a.OSUpdateSnapshots)))
		}
		lines = append(lines, "")
	}

	if len(vol.Docker) > 0 {
		lines = append(lines,
			"### Docker Storage (`docker system df`)",
			"| Type | Total | Active | Size | Reclaimable |",
			"| --- | ---: | ---: | ---: | ---: |",
		)
		for _, r := range vol.Docker {
			lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s |", r.Type, r.TotalCount, r.Active, r.SizeStr, r.ReclaimableStr))
		}
		lines = append(lines, "")
	}

	lines = append(lines, "## Cleanup & Storage Findings", "")
	if len(report.Findings) == 0 {
		lines = append(lines, "No findings exceeded the reporting threshold.", "")
	} else {
		for idx, f := range report.Findings {
			reclaimStr := "review/partial (not auto-counted)"
			if f.ReclaimableBytes != nil {
				reclaimStr = f.ReclaimableHuman
			}
			lines = append(lines,
				fmt.Sprintf("### %d. [%s] %s", idx+1, strings.ToUpper(f.ReclaimScope), f.Title),
				fmt.Sprintf("- **ID**: `%s` | **Category**: `%s` | **Observed**: %s | **Verified Reclaimable**: %s | **Items**: %d", f.ID, f.Category, f.ObservedHuman, reclaimStr, f.ItemCount),
				"- **Details**: "+f.Detail,
			)
			if f.InspectCommand != "" {
				lines = append(lines, fmt.Sprintf("- **Inspect**: `%s`", f.InspectCommand))
			}
			if f.CleanupCommand != "" {
				lines = append(lines, fmt.Sprintf("- **Cleanup**: `%s`", f.CleanupCommand))
			}
			if len(f.Paths) > 0 {
				lines = append(lines, "- **Top Paths**:")
				for i := 0; i < len(f.Paths) && i < 8; i++ {
					p := f.Paths[i]
					extra := ""
					if p.AgeDays != nil {
						extra = fmt.Sprintf(", %dd", *p.AgeDays)
					}
					if p.Stale {
						extra += ", stale"
					}
					lines = append(lines, fmt.Sprintf("  - `%s` (%s%s)", p.Path, p.SizeHuman, extra))
				}
			}
			lines = append(lines, "")
		}
	}

	lines = append(lines, "## Directory Space Tree", "", "```text")
	renderTreeLines(report.SpaceTree, "", true, true, true, false, &lines)
	lines = append(lines, "```", "", "## Unclassified Hotspots", "")
	if len(hints.UnclassifiedHotspots) == 0 {
		lines = append(lines, "No major unexplained directory hotspots detected.")
	} else {
		lines = append(lines,
			"| Path | Total Size | Unexplained Size | % Scanned | Files |",
			"| --- | ---: | ---: | ---: | ---: |",
		)
		for _, hs := range hints.UnclassifiedHotspots {
			lines = append(lines, fmt.Sprintf("| `%s` | %s | %s | %.1f%% | %d |", hs.Path, hs.AllocatedHuman, hs.UnexplainedHuman, hs.PercentOfScanned, hs.FileCount))
		}
	}
	lines = append(lines, "", "## Largest Files", "")
	if len(report.LargestFiles) == 0 {
		lines = append(lines, "No files scanned.")
	} else {
		lines = append(lines,
			"| Size | Logical | Modified (Age) | Category | Path |",
			"| ---: | ---: | --- | --- | --- |",
		)
		for _, f := range report.LargestFiles {
			sparseNote := ""
			if f.IsSparse {
				sparseNote = " (sparse)"
			}
			lines = append(lines, fmt.Sprintf("| %s | %s%s | %s (%dd) | %s | `%s` |", f.AllocatedHuman, f.LogicalHuman, sparseNote, f.MtimeISO, f.AgeDays, f.Category, f.Path))
		}
	}
	lines = append(lines, "", "## File Categories & Age Distribution", "",
		"| Category | Allocated | % Scanned | Files |",
		"| --- | ---: | ---: | ---: |",
	)
	for _, c := range report.FileCategories {
		lines = append(lines, fmt.Sprintf("| %s | %s | %.1f%% | %d |", c.Category, c.AllocatedHuman, c.PercentOfScanned, c.FileCount))
	}
	lines = append(lines, "",
		"| Age Bucket | Allocated | % Scanned | Files |",
		"| --- | ---: | ---: | ---: |",
	)
	for _, a := range report.AgeDistribution {
		lines = append(lines, fmt.Sprintf("| %s | %s | %.1f%% | %d |", a.Label, a.AllocatedHuman, a.PercentOfScanned, a.FileCount))
	}
	lines = append(lines, "")

	if len(report.DuplicateGroups) > 0 {
		hasEstimated := false
		for _, g := range report.DuplicateGroups {
			if g.SavingsEstimated || g.ReclaimableBytes == nil {
				hasEstimated = true
				break
			}
		}
		if hasEstimated {
			lines = append(lines, "## Duplicate Large Files (Estimated — CoW/Unverified Filesystem)", "")
		} else {
			lines = append(lines, "## Verified Duplicate Large Files", "")
		}
		for _, g := range report.DuplicateGroups {
			shortHash := g.SHA256[:min(16, len(g.SHA256))]
			if g.SavingsEstimated || g.ReclaimableBytes == nil {
				lines = append(lines, fmt.Sprintf("- **up to %s estimated** (%d copies x %s, `sha256:%s`; CoW clones may share blocks):", g.EstimatedSavingsHuman, g.Count, g.FileSizeHuman, shortHash))
			} else {
				lines = append(lines, fmt.Sprintf("- **%s reclaimable** (%d copies x %s, `sha256:%s`):", g.ReclaimableHuman, g.Count, g.FileSizeHuman, shortHash))
			}
			for _, dp := range g.Paths {
				lines = append(lines, fmt.Sprintf("  - `%s`", dp))
			}
		}
		lines = append(lines, "")
	}

	iss := report.AccessIssues
	lines = append(lines,
		"## Visibility Gaps & Caveats",
		"",
		fmt.Sprintf("- Permission denied paths: %d | Other I/O errors: %d", iss.PermissionDeniedCount, iss.OtherErrorCount),
	)
	if len(iss.SamplePaths) > 0 {
		var quoted []string
		for i := 0; i < len(iss.SamplePaths) && i < 8; i++ {
			quoted = append(quoted, "`"+iss.SamplePaths[i]+"`")
		}
		lines = append(lines, "- Sample inaccessible paths: "+strings.Join(quoted, ", "))
	}
	if vol.DatalessFilesCount > 0 {
		lines = append(lines, fmt.Sprintf("- Cloud-evicted (dataless) files excluded from local usage and duplicate hashing: %d files (%s logical)", vol.DatalessFilesCount, vol.DatalessLogicalHuman))
	}
	for _, ex := range vol.ExcludedSystemPaths {
		lines = append(lines, fmt.Sprintf("- Excluded system path `%s` (%s): %s", ex.Path, ex.Label, ex.AllocatedHuman))
	}
	for _, d := range hints.UnaccountedSpaceDiagnosis {
		lines = append(lines, "- "+d)
	}
	for _, n := range iss.SystemNotes {
		lines = append(lines, "- System note: "+n)
	}
	lines = append(lines, "",
		"## Agent Analysis Guide",
		"",
		"1. **Safety first**: Never delete or modify user files autonomously. Present options clearly (`FULL`, `PARTIAL`, `REVIEW`) and ask for user confirmation before running destructive commands.",
		"2. **Never delete sealed OS snapshots**: Only `com.apple.TimeMachine.*` snapshots may be thinned; ignore `com.apple.os.update-*`.",
	)
	if len(hints.RecommendedFollowUps) > 0 {
		lines = append(lines, "3. **Recommended read-only follow-up commands**:")
		for _, cmd := range hints.RecommendedFollowUps {
			lines = append(lines, fmt.Sprintf("   - `%s`", cmd))
		}
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}
