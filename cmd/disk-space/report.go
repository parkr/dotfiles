package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type explainedItem struct {
	path  string
	bytes int64
}

func int64Ptr(v int64) *int64 {
	return &v
}

func childBucketForPath(parentKey, childKey string) string {
	if childKey == parentKey || !isWithin(childKey, parentKey) {
		return ""
	}
	rel, err := filepath.Rel(parentKey, childKey)
	if err != nil {
		return ""
	}
	return strings.SplitN(rel, string(filepath.Separator), 2)[0]
}

func quickDirAllocated(path string) int64 {
	var total int64
	stack := []string{path}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(cur)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			epath := filepath.Join(cur, e.Name())
			fi, err := e.Info()
			if err != nil || fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if fi.IsDir() {
				stack = append(stack, epath)
			} else if fi.Mode().IsRegular() {
				if m, ok := statMeta(fi); ok {
					total += m.allocatedBytes
				}
			}
		}
	}
	return total
}

func measureExcludedSystemPaths(target *TargetSpec, hasAPFSSiblings bool) []ExcludedSystemPath {
	if !target.IsDarwin || target.Kind != "boot" {
		return nil
	}
	type cand struct {
		path  string
		label string
	}
	cands := []cand{
		{"/System/Volumes/Data/.Spotlight-V100", "Spotlight Index (Data Volume)"},
		{"/System/Volumes/Data/.Trashes", "Root/System Trashes (Data Volume)"},
	}
	if !hasAPFSSiblings {
		cands = append(cands, cand{"/System/Volumes/VM", "APFS VM / Swap Volume"})
	}
	var res []ExcludedSystemPath
	for _, c := range cands {
		if _, err := os.Stat(c.path); err == nil {
			sz := quickDirAllocated(c.path)
			if sz > 0 {
				res = append(res, ExcludedSystemPath{
					Path:           c.path,
					Label:          c.label,
					AllocatedBytes: sz,
					AllocatedHuman: formatBytes(sz),
				})
			}
		}
	}
	return res
}

func findEnclosingVolume(scanPath string, vols []VolumeListing) (VolumeListing, bool) {
	var best VolumeListing
	bestLen := -1
	for _, vol := range vols {
		if !isWithin(scanPath, vol.MountPoint) {
			continue
		}
		mpLen := len(filepath.Clean(vol.MountPoint))
		if mpLen > bestLen {
			best = vol
			bestLen = mpLen
		}
	}
	return best, bestLen >= 0
}

func buildFindings(
	target *TargetSpec,
	config ScanConfig,
	scan *scanResult,
	apfsInfo *APFSInfo,
	dockerRows []DockerRow,
	dupeGroups []DuplicateGroup,
	verifiedNonCoW bool,
	now time.Time,
) ([]Finding, map[string]bool, []explainedItem, int64) {
	minOptBytes := config.MinFileBytes

	parentKeys := map[string]bool{}
	for _, acc := range scan.watchedAccs {
		if acc.spec.parentKey != "" {
			parentKeys[acc.spec.parentKey] = true
		}
	}

	var findings []Finding
	coveredPaths := map[string]bool{}
	fullCoveredPaths := map[string]bool{}
	var explained []explainedItem
	deductedBytes := map[string]int64{}
	deductedFiles := map[string]int64{}
	deductedBuckets := map[string]map[string]int64{}
	deductedInodes := map[string]map[inodeKey]bool{}
	deductedBucketInodes := map[string]map[string]map[inodeKey]bool{}

	// 1. Specific watched targets (not umbrella parent keys)
	specKeys := make([]string, 0, len(scan.watchedAccs))
	for k := range scan.watchedAccs {
		if !parentKeys[k] {
			specKeys = append(specKeys, k)
		}
	}
	sort.Strings(specKeys)

	for _, key := range specKeys {
		acc := scan.watchedAccs[key]
		if acc.allocatedBytes < minOptBytes {
			continue
		}
		rp := acc.spec.reportPath()

		detail := acc.spec.detail
		if acc.spec.id == "docker_vm_data" && len(dockerRows) > 0 {
			var parts []string
			for _, r := range dockerRows {
				if r.SizeBytes > 0 {
					parts = append(parts, fmt.Sprintf("%s: %s (%s reclaimable)", r.Type, r.SizeStr, r.ReclaimableStr))
				}
			}
			if len(parts) > 0 {
				detail = fmt.Sprintf("%s Live docker df: %s.", detail, strings.Join(parts, "; "))
			}
		}

		_, ageDays := formatAge(acc.newestMtime, now)
		var pathsList []FindingPath
		if len(acc.children) > 0 {
			type kv struct {
				name  string
				bytes int64
			}
			var subs []kv
			for sn, sb := range acc.children {
				if sb > 0 {
					subs = append(subs, kv{sn, sb})
				}
			}
			sort.Slice(subs, func(i, j int) bool {
				if subs[i].bytes != subs[j].bytes {
					return subs[i].bytes > subs[j].bytes
				}
				return subs[i].name < subs[j].name
			})
			limit := min(10, len(subs))
			for i := 0; i < limit; i++ {
				pathsList = append(pathsList, FindingPath{
					Path:      filepath.Join(rp, subs[i].name),
					SizeBytes: subs[i].bytes,
					SizeHuman: formatBytes(subs[i].bytes),
				})
			}
			directRem := acc.directBytes
			if directRem >= minOptBytes || len(pathsList) == 0 {
				sz := directRem
				if sz <= 0 {
					sz = acc.allocatedBytes
				}
				var agePtr *int
				stale := false
				if !acc.newestMtime.IsZero() {
					a := ageDays
					agePtr = &a
					stale = a >= config.StaleDays
				}
				pathsList = append(pathsList, FindingPath{
					Path:      rp + " (direct files)",
					SizeBytes: sz,
					SizeHuman: formatBytes(sz),
					AgeDays:   agePtr,
					Stale:     stale,
				})
			}
		} else {
			var agePtr *int
			stale := false
			if !acc.newestMtime.IsZero() {
				a := ageDays
				agePtr = &a
				stale = a >= config.StaleDays
			}
			pathsList = append(pathsList, FindingPath{
				Path:      rp,
				SizeBytes: acc.allocatedBytes,
				SizeHuman: formatBytes(acc.allocatedBytes),
				AgeDays:   agePtr,
				Stale:     stale,
			})
		}

		scope := acc.spec.reclaimScope
		var reclaimPtr *int64
		reclaimHuman := ""
		if scope == ScopeFull {
			if acc.reclaimableBytes > 0 {
				reclaimPtr = int64Ptr(acc.reclaimableBytes)
				reclaimHuman = formatBytes(acc.reclaimableBytes)
				fullCoveredPaths[rp] = true
				if acc.reclaimableBytes < acc.allocatedBytes {
					scope = ScopePartial
					detail += fmt.Sprintf(" Excludes %s hardlinked outside this directory.", formatBytes(acc.allocatedBytes-acc.reclaimableBytes))
				}
			} else {
				scope = ScopeReview
				detail += fmt.Sprintf(" All %s is hardlinked outside this directory; deleting these links frees 0 B while other links exist.", formatBytes(acc.allocatedBytes))
			}
		}

		findings = append(findings, Finding{
			ID:               acc.spec.id,
			Category:         acc.spec.category,
			Title:            acc.spec.title,
			ReclaimScope:     scope,
			ObservedBytes:    acc.allocatedBytes,
			ObservedHuman:    formatBytes(acc.allocatedBytes),
			ReclaimableBytes: reclaimPtr,
			ReclaimableHuman: reclaimHuman,
			ItemCount:        acc.fileCount,
			Detail:           detail,
			InspectCommand:   acc.spec.inspectCmd,
			CleanupCommand:   acc.spec.cleanupCmd,
			Paths:            pathsList,
		})
		coveredPaths[rp] = true
		explained = append(explained, explainedItem{rp, acc.allocatedBytes})

		if acc.spec.parentKey != "" {
			pk := acc.spec.parentKey
			parentRP := pk
			if parentAcc := scan.watchedAccs[pk]; parentAcc != nil {
				parentRP = parentAcc.spec.reportPath()
			}

			childDeduct := acc.allocatedBytes
			childFiles := acc.fileCount
			if deductedInodes[pk] == nil {
				deductedInodes[pk] = map[inodeKey]bool{}
			}
			for ik, alloc := range acc.hardlinkInodes {
				if deductedInodes[pk][ik] {
					childDeduct -= alloc
					childFiles--
				} else {
					deductedInodes[pk][ik] = true
				}
			}
			if childDeduct < 0 {
				childDeduct = 0
			}
			if childFiles < 0 {
				childFiles = 0
			}
			deductedBytes[pk] += childDeduct
			deductedFiles[pk] += childFiles

			if bucket := childBucketForPath(parentRP, rp); bucket != "" {
				if deductedBuckets[pk] == nil {
					deductedBuckets[pk] = map[string]int64{}
				}
				if deductedBucketInodes[pk] == nil {
					deductedBucketInodes[pk] = map[string]map[inodeKey]bool{}
				}
				if deductedBucketInodes[pk][bucket] == nil {
					deductedBucketInodes[pk][bucket] = map[inodeKey]bool{}
				}
				bDeduct := acc.allocatedBytes
				for ik, alloc := range acc.hardlinkInodes {
					if deductedBucketInodes[pk][bucket][ik] {
						bDeduct -= alloc
					} else {
						deductedBucketInodes[pk][bucket][ik] = true
					}
				}
				if bDeduct < 0 {
					bDeduct = 0
				}
				deductedBuckets[pk][bucket] += bDeduct
			}
		}
	}

	// 2. Umbrella parent directories (net of already-reported children; ScopeReview)
	pKeysSorted := make([]string, 0, len(parentKeys))
	for k := range parentKeys {
		pKeysSorted = append(pKeysSorted, k)
	}
	sort.Strings(pKeysSorted)

	for _, key := range pKeysSorted {
		acc := scan.watchedAccs[key]
		if acc == nil {
			continue
		}
		rp := acc.spec.reportPath()
		netBytes := acc.allocatedBytes - deductedBytes[key]
		if netBytes < 0 {
			netBytes = 0
		}
		if netBytes < minOptBytes {
			continue
		}
		netFiles := acc.fileCount - deductedFiles[key]
		if netFiles < 0 {
			netFiles = 0
		}

		bDeducts := deductedBuckets[key]
		type kv struct {
			name  string
			bytes int64
		}
		var subs []kv
		for sn, sb := range acc.children {
			netSub := sb
			if bDeducts != nil {
				netSub -= bDeducts[sn]
			}
			if netSub > 0 {
				subs = append(subs, kv{sn, netSub})
			}
		}
		sort.Slice(subs, func(i, j int) bool {
			if subs[i].bytes != subs[j].bytes {
				return subs[i].bytes > subs[j].bytes
			}
			return subs[i].name < subs[j].name
		})

		var topChildren []FindingPath
		limit := min(12, len(subs))
		for i := 0; i < limit; i++ {
			topChildren = append(topChildren, FindingPath{
				Path:      filepath.Join(rp, subs[i].name),
				SizeBytes: subs[i].bytes,
				SizeHuman: formatBytes(subs[i].bytes),
			})
		}
		directNet := acc.directBytes
		if directNet >= minOptBytes || len(topChildren) == 0 {
			sz := directNet
			label := rp + " (direct files)"
			if len(topChildren) == 0 {
				sz = netBytes
				label = rp
			}
			topChildren = append(topChildren, FindingPath{
				Path:      label,
				SizeBytes: sz,
				SizeHuman: formatBytes(sz),
			})
		}

		itemCount := netFiles
		if itemCount == 0 {
			itemCount = int64(len(topChildren))
		}

		findings = append(findings, Finding{
			ID:             acc.spec.id,
			Category:       acc.spec.category,
			Title:          acc.spec.title,
			ReclaimScope:   acc.spec.reclaimScope,
			ObservedBytes:  netBytes,
			ObservedHuman:  formatBytes(netBytes),
			ItemCount:      itemCount,
			Detail:         acc.spec.detail,
			InspectCommand: acc.spec.inspectCmd,
			CleanupCommand: acc.spec.cleanupCmd,
			Paths:          topChildren,
		})
		coveredPaths[rp] = true
		explained = append(explained, explainedItem{rp, netBytes})
	}

	// 3. Docker live reclaimable (only if scoped to boot or home, and docker_vm_data wasn't reported)
	hasDockerVM := false
	for _, f := range findings {
		if f.ID == "docker_vm_data" {
			hasDockerVM = true
			break
		}
	}
	if len(dockerRows) > 0 && !hasDockerVM {
		var totalObserved, totalReclaim int64
		var parts []string
		for _, r := range dockerRows {
			totalObserved += r.SizeBytes
			totalReclaim += r.ReclaimableBytes
			if r.ReclaimableBytes > 0 {
				parts = append(parts, fmt.Sprintf("%s: %s reclaimable of %s", r.Type, r.ReclaimableStr, r.SizeStr))
			}
		}
		if totalReclaim >= minOptBytes || totalObserved >= minOptBytes {
			findings = append(findings, Finding{
				ID:             "docker_live_storage",
				Category:       "containers_vms",
				Title:          "Docker Images, Containers & Build Cache",
				ReclaimScope:   ScopePartial,
				ObservedBytes:  totalObserved,
				ObservedHuman:  formatBytes(totalObserved),
				ItemCount:      int64(len(dockerRows)),
				Detail:         "Live docker system df summary: " + strings.Join(parts, "; "),
				InspectCommand: "docker system df -v",
				CleanupCommand: "docker image prune -a && docker builder prune",
				Paths:          []FindingPath{},
			})
		}
	}

	// 4. APFS Local Time Machine Snapshots (boot or external APFS only)
	if apfsInfo != nil && len(apfsInfo.TimeMachineSnapshots) > 0 {
		tmList := apfsInfo.TimeMachineSnapshots
		snapPaths := make([]FindingPath, 0, min(10, len(tmList)))
		for i := 0; i < len(tmList) && i < 10; i++ {
			snapPaths = append(snapPaths, FindingPath{
				Path:      tmList[i],
				SizeBytes: 0,
				SizeHuman: "varies",
			})
		}
		cleanup := ""
		if target.Kind == "boot" {
			cleanup = "sudo tmutil thinlocalsnapshots / 10000000000 4"
		}
		findings = append(findings, Finding{
			ID:             "apfs_timemachine_snapshots",
			Category:       "apfs_snapshots",
			Title:          fmt.Sprintf("APFS Local Time Machine Snapshots (%d)", len(tmList)),
			ReclaimScope:   ScopePartial,
			ObservedBytes:  0,
			ObservedHuman:  "varies (APFS shared blocks)",
			ItemCount:      int64(len(tmList)),
			Detail:         "Local Time Machine snapshots retain deleted blocks until thinned or expired. Sealed OS snapshots (com.apple.os.update-*) are excluded.",
			InspectCommand: "tmutil listlocalsnapshots " + shellQuote(target.MountPoint),
			CleanupCommand: cleanup,
			Paths:          snapPaths,
		})
	}

	// 5. Project build artifacts (split stale vs active so active builds never count toward ReclaimableBytes)
	byKind := map[string][]*artifactAcc{}
	for _, art := range scan.artifactAccs {
		if art.allocatedBytes > 0 {
			byKind[art.kind] = append(byKind[art.kind], art)
		}
	}
	artKinds := make([]string, 0, len(byKind))
	for k := range byKind {
		artKinds = append(artKinds, k)
	}
	sort.Strings(artKinds)

	for _, kind := range artKinds {
		instances := byKind[kind]
		meta, ok := artifactMetadata[kind]
		if !ok {
			meta = artifactMeta{"Build Artifacts (" + kind + ")", ScopeFull, "Regenerable build directories."}
		}

		var staleInst, activeInst []*artifactAcc
		var staleBytes, staleReclaimBytes, activeBytes int64
		for _, inst := range instances {
			coveredPaths[inst.path] = true
			explained = append(explained, explainedItem{inst.path, inst.allocatedBytes})
			_, ageD := formatAge(inst.newestMtime, now)
			if ageD >= config.StaleDays {
				staleInst = append(staleInst, inst)
				staleBytes += inst.allocatedBytes
				staleReclaimBytes += inst.reclaimableBytes
			} else {
				activeInst = append(activeInst, inst)
				activeBytes += inst.allocatedBytes
			}
		}

		buildPaths := func(list []*artifactAcc, isStale bool) []FindingPath {
			sort.Slice(list, func(i, j int) bool {
				if list[i].allocatedBytes != list[j].allocatedBytes {
					return list[i].allocatedBytes > list[j].allocatedBytes
				}
				return list[i].path < list[j].path
			})
			limit := min(12, len(list))
			out := make([]FindingPath, 0, limit)
			for i := 0; i < limit; i++ {
				_, ageD := formatAge(list[i].newestMtime, now)
				a := ageD
				out = append(out, FindingPath{
					Path:      list[i].path,
					SizeBytes: list[i].allocatedBytes,
					SizeHuman: formatBytes(list[i].allocatedBytes),
					AgeDays:   &a,
					Stale:     isStale,
				})
			}
			return out
		}

		if staleBytes >= minOptBytes {
			var reclaimPtr *int64
			reclaimHuman := ""
			scope := meta.reclaimScope
			detail := fmt.Sprintf("%s %d stale directory(s) untouched >= %dd.", meta.detail, len(staleInst), config.StaleDays)
			if scope == ScopeFull {
				if staleReclaimBytes > 0 {
					reclaimPtr = int64Ptr(staleReclaimBytes)
					reclaimHuman = formatBytes(staleReclaimBytes)
					for _, inst := range staleInst {
						if inst.reclaimableBytes > 0 {
							fullCoveredPaths[inst.path] = true
						}
					}
					if staleReclaimBytes < staleBytes {
						scope = ScopePartial
						detail += fmt.Sprintf(" Excludes %s hardlinked outside these stale directories.", formatBytes(staleBytes-staleReclaimBytes))
					}
				} else {
					scope = ScopeReview
					detail += fmt.Sprintf(" All %s is hardlinked outside these stale directories; deleting them frees 0 B while other links exist.", formatBytes(staleBytes))
				}
			}
			findings = append(findings, Finding{
				ID:               "artifact_" + kind,
				Category:         "build_artifacts",
				Title:            meta.title,
				ReclaimScope:     scope,
				ObservedBytes:    staleBytes,
				ObservedHuman:    formatBytes(staleBytes),
				ReclaimableBytes: reclaimPtr,
				ReclaimableHuman: reclaimHuman,
				ItemCount:        int64(len(staleInst)),
				Detail:           detail,
				Paths:            buildPaths(staleInst, true),
			})
		}

		if activeBytes >= minOptBytes {
			findings = append(findings, Finding{
				ID:            "artifact_" + kind + "_active",
				Category:      "build_artifacts",
				Title:         meta.title + " (Active)",
				ReclaimScope:  ScopeReview,
				ObservedBytes: activeBytes,
				ObservedHuman: formatBytes(activeBytes),
				ItemCount:     int64(len(activeInst)),
				Detail:        fmt.Sprintf("%s %d active directory(s) modified within %dd (observational only).", meta.detail, len(activeInst), config.StaleDays),
				Paths:         buildPaths(activeInst, false),
			})
		}
	}

	// 6. Verified duplicate large files (uncovered excess copies only; estimated on CoW/unverified filesystems)
	if len(dupeGroups) > 0 {
		var totalUncoveredSavings int64
		var uncoveredExtraCopies int64
		var uncoveredGroupCount int
		dupePaths := make([]FindingPath, 0, min(10, len(dupeGroups)))
		for _, g := range dupeGroups {
			var uncoveredPaths []string
			var uncoveredSum, uncoveredMax int64
			for idx, p := range g.Paths {
				inFull := false
				for fp := range fullCoveredPaths {
					if isWithin(p, fp) {
						inFull = true
						break
					}
				}
				if inFull {
					continue
				}
				var alloc int64
				if idx < len(g.pathAllocs) {
					alloc = g.pathAllocs[idx]
				}
				uncoveredPaths = append(uncoveredPaths, p)
				uncoveredSum += alloc
				if alloc > uncoveredMax {
					uncoveredMax = alloc
				}
			}
			if len(uncoveredPaths) < 2 {
				continue
			}
			groupSavings := uncoveredSum - uncoveredMax
			if groupSavings <= 0 {
				continue
			}
			totalUncoveredSavings += groupSavings
			uncoveredExtraCopies += int64(len(uncoveredPaths) - 1)
			uncoveredGroupCount++
			if len(dupePaths) < 10 {
				dupePaths = append(dupePaths, FindingPath{
					Path:      fmt.Sprintf("%s (and %d duplicate(s))", uncoveredPaths[0], len(uncoveredPaths)-1),
					SizeBytes: groupSavings,
					SizeHuman: formatBytes(groupSavings),
				})
			}
		}
		if totalUncoveredSavings > 0 {
			scope := ScopeReview
			var reclaimPtr *int64
			reclaimHuman := ""
			detail := "Byte-identical files verified with SHA-256, but copy-on-write/unverified filesystems may share extents across distinct inodes; savings are an upper-bound estimate rather than guaranteed physical bytes."
			if verifiedNonCoW {
				scope = ScopeFull
				reclaimPtr = int64Ptr(totalUncoveredSavings)
				reclaimHuman = formatBytes(totalUncoveredSavings)
				detail = "Byte-identical files verified with SHA-256 on a non-copy-on-write filesystem; keeping one copy reclaims the uncovered duplicates."
			}
			findings = append(findings, Finding{
				ID:               "duplicate_large_files",
				Category:         "duplicates",
				Title:            fmt.Sprintf("Duplicate Large Files (%d groups)", uncoveredGroupCount),
				ReclaimScope:     scope,
				ObservedBytes:    totalUncoveredSavings,
				ObservedHuman:    formatBytes(totalUncoveredSavings),
				ReclaimableBytes: reclaimPtr,
				ReclaimableHuman: reclaimHuman,
				ItemCount:        uncoveredExtraCopies,
				Detail:           detail,
				Paths:            dupePaths,
			})
		}
	}

	// 7. Large installers (.dmg / .pkg / .iso / .mpkg; ScopeReview so never double-counted with Downloads/duplicates)
	if len(scan.installers) > 0 {
		var instTotal int64
		for _, f := range scan.installers {
			instTotal += f.AllocatedBytes
		}
		if instTotal >= minOptBytes {
			limit := min(15, len(scan.installers))
			instPaths := make([]FindingPath, 0, limit)
			for i := 0; i < limit; i++ {
				f := scan.installers[i]
				a := f.AgeDays
				instPaths = append(instPaths, FindingPath{
					Path:      f.Path,
					SizeBytes: f.AllocatedBytes,
					SizeHuman: f.AllocatedHuman,
					AgeDays:   &a,
					Stale:     f.AgeDays >= config.StaleDays,
				})
			}
			findings = append(findings, Finding{
				ID:            "large_installers",
				Category:      "installers",
				Title:         fmt.Sprintf("Disk Images & Installer Packages (%d)", len(scan.installers)),
				ReclaimScope:  ScopeReview,
				ObservedBytes: instTotal,
				ObservedHuman: formatBytes(instTotal),
				ItemCount:     int64(len(scan.installers)),
				Detail:        "Large .dmg/.pkg/.iso/.mpkg files; often safe to delete after installation.",
				Paths:         instPaths,
			})
		}
	}

	// 8. Stale large files outside known watched/artifact paths and installers (ScopeReview)
	installerSet := map[string]bool{}
	for _, f := range scan.installers {
		installerSet[f.Path] = true
	}
	var filteredStale []FileEntry
	var staleTotal int64
	for _, f := range scan.staleLargeFiles {
		if installerSet[f.Path] {
			continue
		}
		covered := false
		for cp := range coveredPaths {
			if isWithin(f.Path, cp) {
				covered = true
				break
			}
		}
		if !covered {
			filteredStale = append(filteredStale, f)
			staleTotal += f.AllocatedBytes
		}
	}
	if len(filteredStale) > 0 && staleTotal >= minOptBytes {
		staleThresh := config.StaleDays
		if !config.StaleDaysExplicit && staleThresh < 180 {
			staleThresh = 180
		}
		limit := min(15, len(filteredStale))
		stalePaths := make([]FindingPath, 0, limit)
		for i := 0; i < limit; i++ {
			f := filteredStale[i]
			a := f.AgeDays
			stalePaths = append(stalePaths, FindingPath{
				Path:      f.Path,
				SizeBytes: f.AllocatedBytes,
				SizeHuman: f.AllocatedHuman,
				AgeDays:   &a,
				Stale:     true,
			})
		}
		findings = append(findings, Finding{
			ID:            "stale_large_files",
			Category:      "stale_files",
			Title:         fmt.Sprintf("Stale Large Files (>= %dd untouched)", staleThresh),
			ReclaimScope:  ScopeReview,
			ObservedBytes: staleTotal,
			ObservedHuman: formatBytes(staleTotal),
			ItemCount:     int64(len(filteredStale)),
			Detail:        "Large files untouched for a long time outside system directories and known caches.",
			Paths:         stalePaths,
		})
	}

	scopeRank := map[string]int{ScopeFull: 0, ScopePartial: 1, ScopeReview: 2}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ObservedBytes != findings[j].ObservedBytes {
			return findings[i].ObservedBytes > findings[j].ObservedBytes
		}
		if scopeRank[findings[i].ReclaimScope] != scopeRank[findings[j].ReclaimScope] {
			return scopeRank[findings[i].ReclaimScope] < scopeRank[findings[j].ReclaimScope]
		}
		return findings[i].Title < findings[j].Title
	})

	var verifiedReclaim int64
	for _, f := range findings {
		if f.ReclaimableBytes != nil {
			verifiedReclaim += *f.ReclaimableBytes
		}
	}

	return findings, coveredPaths, explained, verifiedReclaim
}

func explainedBytesUnder(dirPath string, items []explainedItem) int64 {
	var total int64
	for _, it := range items {
		if it.path != dirPath && isWithin(it.path, dirPath) {
			total += it.bytes
		}
	}
	return total
}

func serializeTree(
	node *dirNode,
	scannedBytes int64,
	maxDepth int,
	minDirBytes int64,
	coveredPaths map[string]bool,
	explained []explainedItem,
	unclassifiedOut *[]UnclassifiedHotspot,
) *TreeNode {
	threshold := max(minDirBytes, int64(float64(scannedBytes)*0.005))
	unclassThreshold := max(minDirBytes, int64(float64(scannedBytes)*0.02))
	maxChildren := 10
	if node.depth == 0 {
		maxChildren = 15
	}

	sortedChildren := make([]*dirNode, 0, len(node.children))
	for _, c := range node.children {
		sortedChildren = append(sortedChildren, c)
	}
	sort.Slice(sortedChildren, func(i, j int) bool {
		if sortedChildren[i].totalAllocated != sortedChildren[j].totalAllocated {
			return sortedChildren[i].totalAllocated > sortedChildren[j].totalAllocated
		}
		return strings.ToLower(sortedChildren[i].name) < strings.ToLower(sortedChildren[j].name)
	})

	kept := make([]*TreeNode, 0)
	otherBytes := node.directAllocated
	otherCount := node.directFiles

	if node.depth < maxDepth && !node.isPackage {
		for _, child := range sortedChildren {
			if len(kept) < maxChildren && child.totalAllocated >= threshold {
				kept = append(kept, serializeTree(
					child, scannedBytes, maxDepth, minDirBytes, coveredPaths, explained, unclassifiedOut,
				))
			} else {
				otherBytes += child.totalAllocated
				otherCount += child.totalFiles
			}
		}
	} else {
		for _, child := range sortedChildren {
			otherBytes += child.totalAllocated
			otherCount += child.totalFiles
		}
	}

	isSysCore := node.path == "/System" || node.path == "/usr" || node.path == "/bin" ||
		node.path == "/sbin" || node.path == "/Library/Apple" ||
		isWithin(node.path, "/System") || isWithin(node.path, "/usr")

	isCovered := false
	for kp := range coveredPaths {
		if isWithin(node.path, kp) {
			isCovered = true
			break
		}
	}

	exp := explainedBytesUnder(node.path, explained)
	unexplained := node.totalAllocated - exp
	if unexplained < 0 {
		unexplained = 0
	}

	unclassified := node.depth > 0 && !isSysCore && !isCovered && unexplained >= unclassThreshold
	if unclassified {
		hasMajorChild := false
		for _, c := range kept {
			if !c.Unclassified {
				continue
			}
			cUnexp := c.SizeBytes - explainedBytesUnder(c.Path, explained)
			if cUnexp < 0 {
				cUnexp = 0
			}
			if cUnexp >= int64(float64(unexplained)*0.65) {
				hasMajorChild = true
				break
			}
		}
		if !hasMajorChild {
			pct := 0.0
			if scannedBytes > 0 {
				pct = math.Round((float64(node.totalAllocated)/float64(scannedBytes))*1000) / 10
			}
			*unclassifiedOut = append(*unclassifiedOut, UnclassifiedHotspot{
				Path:             node.path,
				AllocatedBytes:   node.totalAllocated,
				AllocatedHuman:   formatBytes(node.totalAllocated),
				UnexplainedBytes: unexplained,
				UnexplainedHuman: formatBytes(unexplained),
				PercentOfScanned: pct,
				FileCount:        node.totalFiles,
			})
		}
	}

	pct := 0.0
	if scannedBytes > 0 {
		pct = math.Round((float64(node.totalAllocated)/float64(scannedBytes))*1000) / 10
	}
	return &TreeNode{
		Name:             node.name,
		Path:             node.path,
		SizeBytes:        node.totalAllocated,
		SizeHuman:        formatBytes(node.totalAllocated),
		LogicalBytes:     node.totalLogical,
		PercentOfScanned: pct,
		FileCount:        node.totalFiles,
		IsPackage:        node.isPackage,
		Unclassified:     unclassified,
		OtherBytes:       otherBytes,
		OtherHuman:       formatBytes(otherBytes),
		OtherCount:       otherCount,
		Children:         kept,
	}
}

func diskPressureLevel(usedPercent float64) string {
	switch {
	case usedPercent >= 90.0:
		return "critical"
	case usedPercent >= 80.0:
		return "high"
	case usedPercent >= 65.0:
		return "moderate"
	default:
		return "healthy"
	}
}

func buildReport(
	target *TargetSpec,
	config ScanConfig,
	scan *scanResult,
	homeDir string,
	durationSeconds float64,
	now time.Time,
) *Report {
	if now.IsZero() {
		now = time.Now()
	}
	var systemNotes []string

	totalBytes, usedBytes, freeBytes, err := statFS(target.StatPath)
	if err != nil {
		totalBytes = scan.scannedAllocatedBytes
		usedBytes = scan.scannedAllocatedBytes
		freeBytes = 0
	}

	var apfsInfo *APFSInfo
	var dockerRows []DockerRow
	macosVersion := ""
	fsType := statFSType(target.StatPath)
	if fsType == "" {
		fsType = "unknown"
	}
	deviceNode := ""
	var purgeablePtr *int64
	purgeableHuman := ""
	volName := target.DisplayName

	if !config.NoSystemChecks {
		if target.IsDarwin {
			checkMount := target.MountPoint
			if target.Kind == "boot" {
				checkMount = target.StatPath
			}
			macosVersion = collectMacOSVersion(&systemNotes)
			if info := collectDiskutilInfo(checkMount, &systemNotes); info != nil {
				if s := plistString(info, "FilesystemType"); s != "" {
					fsType = s
				}
				deviceNode = plistString(info, "DeviceNode")
				devID := plistString(info, "DeviceIdentifier")
				if target.Kind != "boot" {
					if vn := plistString(info, "VolumeName"); vn != "" {
						volName = vn
					}
				}
				if cTotal, ok := plistInt64(info, "APFSContainerSize"); ok && cTotal > 0 {
					totalBytes = cTotal
				} else if tSize, ok := plistInt64(info, "TotalSize"); ok && tSize > 0 {
					totalBytes = tSize
				}
				if cFree, ok := plistInt64(info, "APFSContainerFree"); ok && cFree >= 0 {
					freeBytes = cFree
					if totalBytes >= freeBytes {
						usedBytes = totalBytes - freeBytes
					} else {
						usedBytes = 0
					}
				} else if fSpace, ok := plistInt64(info, "FreeSpace"); ok && fSpace >= 0 {
					freeBytes = fSpace
					if totalBytes >= freeBytes {
						usedBytes = totalBytes - freeBytes
					} else {
						usedBytes = 0
					}
				}
				if rawPurge, ok := plistInt64(info, "PurgeableSpace"); ok && rawPurge > 0 {
					p := rawPurge
					purgeablePtr = &p
					purgeableHuman = formatBytes(p)
				}
				if strings.EqualFold(fsType, "apfs") && (target.Kind == "boot" || target.Kind == "external") {
					apfsInfo = collectAPFSInfo(target, devID, &systemNotes)
				}
			}
		} else {
			if vol, ok := findEnclosingVolume(target.ScanPath, listVolumes(false, target.VolumesDir)); ok {
				if vol.Filesystem != "" && vol.Filesystem != "unknown" {
					fsType = vol.Filesystem
				}
				deviceNode = vol.Device
				if target.Kind != "directory" {
					volName = vol.Name
				}
			}
		}

		// Scope Docker queries strictly to boot or home-containing scans.
		if target.Kind == "boot" || (homeDir != "" && isWithin(homeDir, target.ScanPath)) {
			dockerRows = collectDockerInfo(&systemNotes)
		}
	}

	var excludedSysPaths []ExcludedSystemPath
	if !config.NoSystemChecks {
		excludedSysPaths = measureExcludedSystemPaths(target, apfsInfo != nil)
	}

	usedPct := 0.0
	if totalBytes > 0 {
		usedPct = math.Round((float64(usedBytes)/float64(totalBytes))*1000) / 10
	}
	var siblingBytes int64
	if apfsInfo != nil {
		siblingBytes = apfsInfo.SiblingVolumesBytes
	}
	var excludedSysBytes int64
	for _, ex := range excludedSysPaths {
		excludedSysBytes += ex.AllocatedBytes
	}

	var unaccountedBytes, cloneOverlapBytes int64
	if target.Kind != "directory" {
		accounted := scan.scannedAllocatedBytes + siblingBytes + excludedSysBytes
		if usedBytes >= accounted {
			unaccountedBytes = usedBytes - accounted
		} else {
			cloneOverlapBytes = accounted - usedBytes
		}
	}

	verifiedNonCoW := isNonCopyOnWriteFS(fsType)
	var dupeGroups []DuplicateGroup
	if !config.NoDupes {
		dupeGroups = findDuplicateGroups(scan.dupeCandidates, 20, verifiedNonCoW)
	}
	if dupeGroups == nil {
		dupeGroups = []DuplicateGroup{}
	}

	findings, coveredPaths, explained, verifiedReclaim := buildFindings(
		target, config, scan, apfsInfo, dockerRows, dupeGroups, verifiedNonCoW, now,
	)

	var hotspots []UnclassifiedHotspot
	tree := serializeTree(
		scan.rootNode, scan.scannedAllocatedBytes, config.MaxDepth, config.MinDirBytes,
		coveredPaths, explained, &hotspots,
	)
	sort.Slice(hotspots, func(i, j int) bool {
		if hotspots[i].UnexplainedBytes != hotspots[j].UnexplainedBytes {
			return hotspots[i].UnexplainedBytes > hotspots[j].UnexplainedBytes
		}
		return hotspots[i].Path < hotspots[j].Path
	})
	if len(hotspots) > 10 {
		hotspots = hotspots[:10]
	}
	if hotspots == nil {
		hotspots = []UnclassifiedHotspot{}
	}

	var fileCategories []CategoryStat
	for _, cat := range categoryOrder {
		st := scan.categoryStats[cat]
		if st[2] == 0 && st[0] == 0 {
			continue
		}
		pct := 0.0
		if scan.scannedAllocatedBytes > 0 {
			pct = math.Round((float64(st[0])/float64(scan.scannedAllocatedBytes))*1000) / 10
		}
		fileCategories = append(fileCategories, CategoryStat{
			Category:         cat,
			AllocatedBytes:   st[0],
			AllocatedHuman:   formatBytes(st[0]),
			LogicalBytes:     st[1],
			PercentOfScanned: pct,
			FileCount:        st[2],
		})
	}
	sort.Slice(fileCategories, func(i, j int) bool {
		if fileCategories[i].AllocatedBytes != fileCategories[j].AllocatedBytes {
			return fileCategories[i].AllocatedBytes > fileCategories[j].AllocatedBytes
		}
		return fileCategories[i].Category < fileCategories[j].Category
	})

	ageDist := make([]AgeBucket, 0, len(ageBucketDefs))
	for _, def := range ageBucketDefs {
		st := scan.ageStats[def.key]
		pct := 0.0
		if scan.scannedAllocatedBytes > 0 {
			pct = math.Round((float64(st[0])/float64(scan.scannedAllocatedBytes))*1000) / 10
		}
		ageDist = append(ageDist, AgeBucket{
			Bucket:           def.key,
			Label:            def.label,
			AllocatedBytes:   st[0],
			AllocatedHuman:   formatBytes(st[0]),
			PercentOfScanned: pct,
			FileCount:        st[1],
		})
	}

	var reviewObserved int64
	for _, f := range findings {
		if f.ReclaimableBytes != nil {
			if f.ObservedBytes > *f.ReclaimableBytes {
				reviewObserved += f.ObservedBytes - *f.ReclaimableBytes
			}
		} else {
			reviewObserved += f.ObservedBytes
		}
	}

	diagnosis := []string{}
	if target.Kind != "directory" && unaccountedBytes > max(1000*1000*1000, int64(float64(usedBytes)*0.05)) {
		if apfsInfo != nil && len(apfsInfo.Snapshots) > 0 {
			diagnosis = append(diagnosis, fmt.Sprintf("APFS local snapshots (%d detected) hold blocks freed by deleted files.", len(apfsInfo.Snapshots)))
		}
		if scan.permissionDeniedCount > 0 {
			diagnosis = append(diagnosis, fmt.Sprintf("%d permission-denied path(s) could not be measured (run with sudo or grant Full Disk Access).", scan.permissionDeniedCount))
		}
		if purgeablePtr != nil && *purgeablePtr > 0 {
			diagnosis = append(diagnosis, fmt.Sprintf("macOS reports %s of purgeable space.", purgeableHuman))
		}
		if siblingBytes > 0 {
			diagnosis = append(diagnosis, fmt.Sprintf("APFS sibling volumes consume %s in the same container.", formatBytes(siblingBytes)))
		}
		if len(diagnosis) == 0 {
			diagnosis = append(diagnosis, "Unaccounted space is typically held by APFS snapshots, restricted system/user paths, or open-unlinked files.")
		}
	} else if cloneOverlapBytes > 100*1000*1000 {
		diagnosis = append(diagnosis, fmt.Sprintf("Scanned file blocks exceed volume usage by %s, indicating APFS copy-on-write clones or transparent compression.", formatBytes(cloneOverlapBytes)))
	}

	followUps := []string{}
	for i := 0; i < len(hotspots) && i < 4; i++ {
		followUps = append(followUps, fmt.Sprintf("disk-space %s --depth %d --format ai", shellQuote(hotspots[i].Path), min(config.MaxDepth+2, 6)))
	}
	if apfsInfo != nil && len(apfsInfo.TimeMachineSnapshots) > 0 {
		followUps = append(followUps, "tmutil listlocalsnapshots "+shellQuote(target.MountPoint))
	}
	if len(dockerRows) > 0 {
		followUps = append(followUps, "docker system df -v")
	}
	if scan.permissionDeniedCount > 0 && target.IsDarwin {
		followUps = append(followUps, fmt.Sprintf("sudo disk-space %s --format ai", shellQuote(target.ScanPath)))
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	sampleErrs := scan.sampleErrorPaths
	if sampleErrs == nil {
		sampleErrs = []string{}
	}
	if systemNotes == nil {
		systemNotes = []string{}
	}
	largestFiles := scan.largestFiles
	if largestFiles == nil {
		largestFiles = []FileEntry{}
	}
	if findings == nil {
		findings = []Finding{}
	}

	return &Report{
		SchemaVersion:       SchemaVersion,
		GeneratedAt:         now.UTC().Format(time.RFC3339),
		Hostname:            hostname,
		OS:                  osReleaseLabel(),
		ScanDurationSeconds: math.Round(durationSeconds*100) / 100,
		ScanConfig: ScanConfigSnapshot{
			TopN:         config.TopN,
			MaxDepth:     config.MaxDepth,
			MinDirBytes:  config.MinDirBytes,
			MinFileBytes: config.MinFileBytes,
			StaleDays:    config.StaleDays,
			DupeMinBytes: config.DupeMinBytes,
			DupesEnabled: !config.NoDupes,
			Workers:      config.Workers,
		},
		Volume: VolumeSummary{
			TargetInput:                    target.RawInput,
			ScanPath:                       target.ScanPath,
			StatPath:                       target.StatPath,
			Kind:                           target.Kind,
			Name:                           volName,
			Filesystem:                     fsType,
			Device:                         deviceNode,
			MacOSVersion:                   macosVersion,
			TotalBytes:                     totalBytes,
			TotalHuman:                     formatBytes(totalBytes),
			UsedBytes:                      usedBytes,
			UsedHuman:                      formatBytes(usedBytes),
			FreeBytes:                      freeBytes,
			FreeHuman:                      formatBytes(freeBytes),
			UsedPercent:                    usedPct,
			PurgeableBytes:                 purgeablePtr,
			PurgeableHuman:                 purgeableHuman,
			ScannedAllocatedBytes:          scan.scannedAllocatedBytes,
			ScannedAllocatedHuman:          formatBytes(scan.scannedAllocatedBytes),
			ScannedLogicalBytes:            scan.scannedLogicalBytes,
			ScannedLogicalHuman:            formatBytes(scan.scannedLogicalBytes),
			FilesScanned:                   scan.filesScanned,
			DirsScanned:                    scan.dirsScanned,
			SymlinksSkipped:                scan.symlinksSkipped,
			HardlinksDeduped:               scan.hardlinksDeduped,
			HardlinkSavedBytes:             scan.hardlinkSavedBytes,
			DatalessFilesCount:             scan.datalessFilesCount,
			DatalessLogicalBytes:           scan.datalessLogicalBytes,
			DatalessLogicalHuman:           formatBytes(scan.datalessLogicalBytes),
			UnaccountedBytes:               unaccountedBytes,
			UnaccountedHuman:               formatBytes(unaccountedBytes),
			CloneOrCompressionOverlap:      cloneOverlapBytes,
			CloneOrCompressionOverlapHuman: formatBytes(cloneOverlapBytes),
			APFS:                           apfsInfo,
			Docker:                         dockerRows,
			ExcludedSystemPaths:            excludedSysPaths,
		},
		SpaceTree:       tree,
		Findings:        findings,
		LargestFiles:    largestFiles,
		FileCategories:  fileCategories,
		AgeDistribution: ageDist,
		DuplicateGroups: dupeGroups,
		AccessIssues: AccessIssues{
			PermissionDeniedCount: scan.permissionDeniedCount,
			OtherErrorCount:       scan.otherErrorCount,
			SamplePaths:           sampleErrs,
			SystemNotes:           systemNotes,
		},
		AIAnalysisHints: AIHints{
			DiskPressure:              diskPressureLevel(usedPct),
			VerifiedReclaimableBytes:  verifiedReclaim,
			VerifiedReclaimableHuman:  formatBytes(verifiedReclaim),
			ReviewObservedBytes:       reviewObserved,
			ReviewObservedHuman:       formatBytes(reviewObserved),
			UnclassifiedHotspots:      hotspots,
			UnaccountedSpaceDiagnosis: diagnosis,
			RecommendedFollowUps:      followUps,
		},
	}
}
