package main

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type ScanConfig struct {
	TopN              int
	MaxDepth          int
	MinDirBytes       int64
	MinFileBytes      int64
	StaleDays         int
	StaleDaysExplicit bool
	DupeMinBytes      int64
	NoDupes           bool
	NoSystemChecks    bool
	Quiet             bool
	Workers           int
}

type dirNode struct {
	name            string
	path            string
	depth           int
	isPackage       bool
	directAllocated int64
	directLogical   int64
	directFiles     int64
	totalAllocated  int64
	totalLogical    int64
	totalFiles      int64
	children        map[string]*dirNode
}

type watchedSpec struct {
	key            string
	scopedPath     string
	id             string
	category       string
	title          string
	reclaimScope   string
	detail         string
	inspectCmd     string
	cleanupCmd     string
	parentKey      string
	isCacheOrTrash bool
	trackChildren  bool
}

func (s *watchedSpec) reportPath() string {
	if s.scopedPath != "" {
		return s.scopedPath
	}
	return s.key
}

type watchedAcc struct {
	spec                *watchedSpec
	allocatedBytes      int64
	reclaimableBytes    int64
	sharedHardlinkBytes int64
	directBytes         int64
	logicalBytes        int64
	fileCount           int64
	newestMtime         time.Time
	children            map[string]int64
	hardlinkInodes      map[inodeKey]int64
}

type artifactAcc struct {
	path                string
	kind                string
	allocatedBytes      int64
	reclaimableBytes    int64
	sharedHardlinkBytes int64
	logicalBytes        int64
	fileCount           int64
	newestMtime         time.Time
}

type dupeCandidate struct {
	path    string
	alloc   int64
	logical int64
}

type scanResult struct {
	rootNode              *dirNode
	scannedAllocatedBytes int64
	scannedLogicalBytes   int64
	filesScanned          int64
	dirsScanned           int64
	symlinksSkipped       int64
	hardlinksDeduped      int64
	hardlinkSavedBytes    int64
	datalessFilesCount    int64
	datalessLogicalBytes  int64
	categoryStats         map[string][3]int64
	ageStats              map[string][2]int64
	largestFiles          []FileEntry
	installers            []FileEntry
	staleLargeFiles       []FileEntry
	watchedAccs           map[string]*watchedAcc
	artifactAccs          []*artifactAcc
	dupeCandidates        map[int64][]dupeCandidate
	permissionDeniedCount int64
	otherErrorCount       int64
	sampleErrorPaths      []string
}

var ageBucketDefs = []struct {
	key   string
	label string
	minD  int
	maxD  int // -1 means unbounded
}{
	{"lt_30d", "< 30 days", 0, 30},
	{"30_to_90d", "30-90 days", 30, 90},
	{"90_to_365d", "90-365 days", 90, 365},
	{"1_to_2y", "1-2 years", 365, 730},
	{"gt_2y", "> 2 years", 730, -1},
}

func ageBucketForDays(days int) string {
	for _, b := range ageBucketDefs {
		if days >= b.minD && (b.maxD < 0 || days < b.maxD) {
			return b.key
		}
	}
	return "gt_2y"
}

func formatAge(mt, now time.Time) (string, int) {
	if mt.IsZero() {
		return "unknown", 0
	}
	age := int(now.Sub(mt).Hours() / 24)
	if age < 0 {
		age = 0
	}
	return mt.UTC().Format("2006-01-02"), age
}

func buildWatchedSpecs(target *TargetSpec, homeDir string) map[string]*watchedSpec {
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	if homeDir != "" {
		if rp, err := filepath.EvalSymlinks(homeDir); err == nil {
			homeDir = rp
		}
	}

	normScan := filepath.Clean(target.ScanPath)
	out := map[string]*watchedSpec{}
	add := func(s *watchedSpec) {
		s.key = filepath.Clean(s.key)
		if s.parentKey != "" {
			s.parentKey = filepath.Clean(s.parentKey)
		}
		if isWithin(s.key, normScan) {
			out[s.key] = s
			return
		}
		if isWithin(normScan, s.key) {
			scoped := *s
			scoped.scopedPath = normScan
			scoped.cleanupCmd = ""
			if scoped.inspectCmd != "" {
				parts := strings.Fields(scoped.inspectCmd)
				if len(parts) >= 2 && parts[0] == "ls" {
					scoped.inspectCmd = parts[0] + " " + parts[1] + " " + shellQuote(normScan)
				} else {
					scoped.inspectCmd = "ls -lh " + shellQuote(normScan)
				}
			}
			out[s.key] = &scoped
		}
	}

	if homeDir != "" {
		userCaches := filepath.Join(homeDir, "Library", "Caches")
		dotCache := filepath.Join(homeDir, ".cache")
		appSupport := filepath.Join(homeDir, "Library", "Application Support")
		containers := filepath.Join(homeDir, "Library", "Containers")

		// Trash (review only)
		trashDir := filepath.Join(homeDir, ".Trash")
		add(&watchedSpec{
			key:            trashDir,
			id:             "user_trash",
			category:       "trash",
			title:          "User Trash (~/.Trash)",
			reclaimScope:   ScopeReview,
			detail:         "Deleted files remaining in Trash until emptied via Finder.",
			inspectCmd:     "ls -lh " + shellQuote(trashDir),
			isCacheOrTrash: true,
			trackChildren:  true,
		})

		// Safe, fully rebuildable caches (ScopeFull)
		derivedData := filepath.Join(homeDir, "Library", "Developer", "Xcode", "DerivedData")
		add(&watchedSpec{
			key:            derivedData,
			id:             "xcode_derived_data",
			category:       "developer_cache",
			title:          "Xcode DerivedData",
			reclaimScope:   ScopeFull,
			detail:         "Intermediate build artifacts and indexes; Xcode regenerates them automatically.",
			inspectCmd:     "ls -lht " + shellQuote(derivedData),
			isCacheOrTrash: true,
			trackChildren:  true,
		})

		simCaches := filepath.Join(homeDir, "Library", "Developer", "CoreSimulator", "Caches")
		add(&watchedSpec{
			key:            simCaches,
			id:             "coresimulator_caches",
			category:       "developer_cache",
			title:          "CoreSimulator Caches",
			reclaimScope:   ScopeFull,
			detail:         "Cached simulator dyld/runtime caches; regenerated automatically.",
			inspectCmd:     "ls -lh " + shellQuote(simCaches),
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "Homebrew"),
			id:             "homebrew_cache",
			category:       "package_cache",
			title:          "Homebrew Download Cache",
			reclaimScope:   ScopeFull,
			detail:         "Cached Homebrew bottles and archives.",
			cleanupCmd:     "brew cleanup --prune=all -s",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(homeDir, ".npm"),
			id:             "npm_cache",
			category:       "package_cache",
			title:          "npm Cache (~/.npm)",
			reclaimScope:   ScopeFull,
			detail:         "Cached npm tarballs and npx packages.",
			cleanupCmd:     "npm cache clean --force",
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "Yarn"),
			id:             "yarn_library_cache",
			category:       "package_cache",
			title:          "Yarn Cache (Library/Caches)",
			reclaimScope:   ScopeFull,
			detail:         "Cached Yarn packages.",
			cleanupCmd:     "yarn cache clean",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})
		add(&watchedSpec{
			key:            filepath.Join(dotCache, "yarn"),
			id:             "yarn_dot_cache",
			category:       "package_cache",
			title:          "Yarn Cache (~/.cache/yarn)",
			reclaimScope:   ScopeFull,
			detail:         "Cached Yarn packages.",
			cleanupCmd:     "yarn cache clean",
			parentKey:      dotCache,
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "pip"),
			id:             "pip_library_cache",
			category:       "package_cache",
			title:          "pip Cache (Library/Caches)",
			reclaimScope:   ScopeFull,
			detail:         "Cached Python wheels and source distributions.",
			cleanupCmd:     "pip cache purge",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})
		add(&watchedSpec{
			key:            filepath.Join(dotCache, "pip"),
			id:             "pip_dot_cache",
			category:       "package_cache",
			title:          "pip Cache (~/.cache/pip)",
			reclaimScope:   ScopeFull,
			detail:         "Cached Python wheels and source distributions.",
			cleanupCmd:     "pip cache purge",
			parentKey:      dotCache,
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "uv"),
			id:             "uv_library_cache",
			category:       "package_cache",
			title:          "uv Cache (Library/Caches)",
			reclaimScope:   ScopeFull,
			detail:         "Cached uv Python wheels and archives.",
			cleanupCmd:     "uv cache clean",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})
		add(&watchedSpec{
			key:            filepath.Join(dotCache, "uv"),
			id:             "uv_dot_cache",
			category:       "package_cache",
			title:          "uv Cache (~/.cache/uv)",
			reclaimScope:   ScopeFull,
			detail:         "Cached uv Python wheels and archives.",
			cleanupCmd:     "uv cache clean",
			parentKey:      dotCache,
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "go-build"),
			id:             "go_build_library_cache",
			category:       "package_cache",
			title:          "Go Build Cache (Library/Caches)",
			reclaimScope:   ScopeFull,
			detail:         "Compiled Go build cache.",
			cleanupCmd:     "go clean -cache",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})
		add(&watchedSpec{
			key:            filepath.Join(dotCache, "go-build"),
			id:             "go_build_dot_cache",
			category:       "package_cache",
			title:          "Go Build Cache (~/.cache/go-build)",
			reclaimScope:   ScopeFull,
			detail:         "Compiled Go build cache.",
			cleanupCmd:     "go clean -cache",
			parentKey:      dotCache,
			isCacheOrTrash: true,
		})

		add(&watchedSpec{
			key:            filepath.Join(userCaches, "CocoaPods"),
			id:             "cocoapods_cache",
			category:       "package_cache",
			title:          "CocoaPods Cache",
			reclaimScope:   ScopeFull,
			detail:         "Cached CocoaPods specs and pods.",
			cleanupCmd:     "pod cache clean --all",
			parentKey:      userCaches,
			isCacheOrTrash: true,
		})

		mailDl := filepath.Join(containers, "com.apple.mail", "Data", "Library", "Mail Downloads")
		add(&watchedSpec{
			key:            mailDl,
			id:             "mail_downloads",
			category:       "attachments",
			title:          "Apple Mail Cached Attachments",
			reclaimScope:   ScopeFull,
			detail:         "Locally cached copies of opened Mail attachments (originals stay on mail server).",
			inspectCmd:     "ls -lh " + shellQuote(mailDl),
			parentKey:      containers,
			isCacheOrTrash: true,
		})

		// Partial-prune tool stores (ScopePartial -> ReclaimableBytes = nil)
		add(&watchedSpec{
			key:            filepath.Join(homeDir, "Library", "Developer", "CoreSimulator", "Devices"),
			id:             "coresimulator_devices",
			category:       "developer_cache",
			title:          "CoreSimulator Devices",
			reclaimScope:   ScopePartial,
			detail:         "Simulator device disks; only unavailable/unused devices should be pruned.",
			inspectCmd:     "xcrun simctl list devices",
			cleanupCmd:     "xcrun simctl delete unavailable",
			isCacheOrTrash: true,
		})

		for idx, p := range []string{
			filepath.Join(homeDir, "Library", "pnpm", "store"),
			filepath.Join(homeDir, ".pnpm-store"),
			filepath.Join(homeDir, ".local", "share", "pnpm", "store"),
		} {
			add(&watchedSpec{
				key:            p,
				id:             fmt.Sprintf("pnpm_store_%d", idx),
				category:       "package_cache",
				title:          "pnpm Store",
				reclaimScope:   ScopePartial,
				detail:         "Shared pnpm package store; only unreferenced packages can be pruned.",
				cleanupCmd:     "pnpm store prune",
				isCacheOrTrash: true,
			})
		}

		add(&watchedSpec{
			key:            filepath.Join(homeDir, "go", "pkg", "mod"),
			id:             "go_mod_cache",
			category:       "package_cache",
			title:          "Go Module Cache",
			reclaimScope:   ScopePartial,
			detail:         "Downloaded Go module cache.",
			cleanupCmd:     "go clean -modcache",
			isCacheOrTrash: true,
		})

		cargoReg := filepath.Join(homeDir, ".cargo", "registry")
		add(&watchedSpec{
			key:            cargoReg,
			id:             "cargo_registry",
			category:       "package_cache",
			title:          "Cargo Registry Cache",
			reclaimScope:   ScopePartial,
			detail:         "Cached Rust crate archives and unpacked sources.",
			inspectCmd:     "ls -lh " + shellQuote(cargoReg),
			isCacheOrTrash: true,
		})

		gradleCache := filepath.Join(homeDir, ".gradle", "caches")
		add(&watchedSpec{
			key:            gradleCache,
			id:             "gradle_cache",
			category:       "package_cache",
			title:          "Gradle Caches",
			reclaimScope:   ScopePartial,
			detail:         "Cached Gradle dependencies and wrapper artifacts.",
			inspectCmd:     "ls -lh " + shellQuote(gradleCache),
			isCacheOrTrash: true,
		})

		// Containers / VMs (ScopePartial)
		add(&watchedSpec{
			key:          filepath.Join(containers, "com.docker.docker", "Data", "vms"),
			id:           "docker_vm_data",
			category:     "containers_vms",
			title:        "Docker Desktop VM Disk",
			reclaimScope: ScopePartial,
			detail:       "Docker VM disk holding images, containers, volumes, and build cache.",
			inspectCmd:   "docker system df -v",
			cleanupCmd:   "docker image prune -a && docker builder prune",
			parentKey:    containers,
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".orbstack"),
			id:           "orbstack_data",
			category:     "containers_vms",
			title:        "OrbStack Containers & VMs",
			reclaimScope: ScopePartial,
			detail:       "OrbStack Linux machines and Docker image/container storage.",
			inspectCmd:   "orb list && docker system df -v",
			cleanupCmd:   "docker image prune -a && docker builder prune",
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".colima"),
			id:           "colima_data",
			category:     "containers_vms",
			title:        "Colima VM Images",
			reclaimScope: ScopePartial,
			detail:       "Colima container runtime virtual machine disks.",
			inspectCmd:   "colima list",
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".lima"),
			id:           "lima_data",
			category:     "containers_vms",
			title:        "Lima Virtual Machines",
			reclaimScope: ScopePartial,
			detail:       "Lima Linux VM disk images.",
			inspectCmd:   "limactl list",
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".local", "share", "containers"),
			id:           "podman_containers",
			category:     "containers_vms",
			title:        "Podman / Local Containers",
			reclaimScope: ScopePartial,
			detail:       "Rootless container image and volume storage.",
			inspectCmd:   "podman system df",
		})

		// Review buckets (ScopeReview -> ReclaimableBytes = nil)
		archivesDir := filepath.Join(homeDir, "Library", "Developer", "Xcode", "Archives")
		add(&watchedSpec{
			key:           archivesDir,
			id:            "xcode_archives",
			category:      "developer_data",
			title:         "Xcode App Archives",
			reclaimScope:  ScopeReview,
			detail:        "Archived app builds and dSYMs; keep versions needed for symbolication.",
			inspectCmd:    "ls -lht " + shellQuote(archivesDir),
			trackChildren: true,
		})
		for _, plat := range []string{"iOS", "watchOS", "tvOS"} {
			dsDir := filepath.Join(homeDir, "Library", "Developer", "Xcode", plat+" DeviceSupport")
			add(&watchedSpec{
				key:            dsDir,
				id:             "xcode_" + strings.ToLower(plat) + "_device_support",
				category:       "developer_cache",
				title:          "Xcode " + plat + " DeviceSupport",
				reclaimScope:   ScopeReview,
				detail:         "Debug symbols cached per device OS version.",
				inspectCmd:     "ls -lh " + shellQuote(dsDir),
				isCacheOrTrash: true,
			})
		}

		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".ollama", "models"),
			id:           "ollama_models",
			category:     "ai_models",
			title:        "Ollama Local LLM Models",
			reclaimScope: ScopeReview,
			detail:       "Downloaded local LLM weights; remove unused models via ollama rm.",
			inspectCmd:   "ollama list",
		})
		hfDir := filepath.Join(dotCache, "huggingface")
		add(&watchedSpec{
			key:            hfDir,
			id:             "huggingface_cache",
			category:       "ai_models",
			title:          "Hugging Face Model Cache",
			reclaimScope:   ScopeReview,
			detail:         "Cached model weights and tokenizers.",
			inspectCmd:     "ls -lh " + shellQuote(hfDir),
			parentKey:      dotCache,
			isCacheOrTrash: true,
			trackChildren:  true,
		})
		lmDir := filepath.Join(homeDir, ".lmstudio", "models")
		add(&watchedSpec{
			key:           lmDir,
			id:            "lmstudio_models",
			category:      "ai_models",
			title:         "LM Studio Models",
			reclaimScope:  ScopeReview,
			detail:        "Downloaded GGUF/MLX local models.",
			inspectCmd:    "ls -lh " + shellQuote(lmDir),
			trackChildren: true,
		})

		add(&watchedSpec{
			key:           filepath.Join(homeDir, ".rustup", "toolchains"),
			id:            "rustup_toolchains",
			category:      "developer_data",
			title:         "Rustup Toolchains",
			reclaimScope:  ScopeReview,
			detail:        "Installed Rust toolchains; uninstall old ones via rustup.",
			inspectCmd:    "rustup toolchain list",
			trackChildren: true,
		})
		add(&watchedSpec{
			key:           filepath.Join(homeDir, ".rbenv", "versions"),
			id:            "rbenv_versions",
			category:      "developer_data",
			title:         "rbenv Ruby Versions",
			reclaimScope:  ScopeReview,
			detail:        "Installed Ruby interpreters; inspect unused versions via rbenv.",
			inspectCmd:    "rbenv versions",
			trackChildren: true,
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, ".vagrant.d", "boxes"),
			id:           "vagrant_boxes",
			category:     "containers_vms",
			title:        "Vagrant VM Boxes",
			reclaimScope: ScopeReview,
			detail:       "Downloaded Vagrant base boxes.",
			inspectCmd:   "vagrant box list",
		})

		iosBackupDir := filepath.Join(appSupport, "MobileSync", "Backup")
		add(&watchedSpec{
			key:           iosBackupDir,
			id:            "ios_backups",
			category:      "backups",
			title:         "iOS Device Backups",
			reclaimScope:  ScopeReview,
			detail:        "Local iPhone/iPad backups; manage via Finder or System Settings.",
			inspectCmd:    "ls -lht " + shellQuote(iosBackupDir),
			parentKey:     appSupport,
			trackChildren: true,
		})

		userLogs := filepath.Join(homeDir, "Library", "Logs")
		add(&watchedSpec{
			key:            userLogs,
			id:             "user_logs",
			category:       "logs",
			title:          "User Application Logs",
			reclaimScope:   ScopeReview,
			detail:         "Application logs and diagnostic reports in ~/Library/Logs.",
			inspectCmd:     "ls -lhS " + shellQuote(userLogs),
			isCacheOrTrash: true,
			trackChildren:  true,
		})

		downloadsDir := filepath.Join(homeDir, "Downloads")
		add(&watchedSpec{
			key:           downloadsDir,
			id:            "downloads_dir",
			category:      "downloads",
			title:         "Downloads Folder (~/Downloads)",
			reclaimScope:  ScopeReview,
			detail:        "User downloads; review before removing old installers or archives.",
			inspectCmd:    "ls -lhS " + shellQuote(downloadsDir),
			trackChildren: true,
		})
		add(&watchedSpec{
			key:          filepath.Join(homeDir, "Library", "Messages", "Attachments"),
			id:           "messages_attachments",
			category:     "attachments",
			title:        "Messages Attachments",
			reclaimScope: ScopeReview,
			detail:       "Media attachments stored locally by Apple Messages.",
		})

		// Umbrella directories (net of separately-reported children; ScopeReview!)
		add(&watchedSpec{
			key:            userCaches,
			id:             "user_library_caches",
			category:       "caches",
			title:          "Other User Caches (~/Library/Caches)",
			reclaimScope:   ScopeReview,
			detail:         "Application and browser caches excluding separately listed dev/package caches.",
			inspectCmd:     "ls -lh " + shellQuote(userCaches),
			isCacheOrTrash: true,
			trackChildren:  true,
		})
		add(&watchedSpec{
			key:            dotCache,
			id:             "user_dot_cache",
			category:       "caches",
			title:          "Other XDG Caches (~/.cache)",
			reclaimScope:   ScopeReview,
			detail:         "CLI and ML tool caches excluding separately listed sub-caches.",
			inspectCmd:     "ls -lh " + shellQuote(dotCache),
			isCacheOrTrash: true,
			trackChildren:  true,
		})
		add(&watchedSpec{
			key:           appSupport,
			id:            "app_support_hotspots",
			category:      "app_data",
			title:         "Application Support (~/Library/Application Support)",
			reclaimScope:  ScopeReview,
			detail:        "Installed app data and Electron caches (excluding iOS MobileSync backups).",
			inspectCmd:    "ls -lh " + shellQuote(appSupport),
			trackChildren: true,
		})
		add(&watchedSpec{
			key:           containers,
			id:            "containers_hotspots",
			category:      "app_data",
			title:         "Sandboxed App Containers (~/Library/Containers)",
			reclaimScope:  ScopeReview,
			detail:        "Sandboxed macOS app storage (excluding Docker VM and Mail Downloads).",
			inspectCmd:    "ls -lh " + shellQuote(containers),
			trackChildren: true,
		})
		groupContainers := filepath.Join(homeDir, "Library", "Group Containers")
		add(&watchedSpec{
			key:           groupContainers,
			id:            "group_containers_hotspots",
			category:      "app_data",
			title:         "Shared App Group Containers",
			reclaimScope:  ScopeReview,
			detail:        "Shared app suite data (e.g. Microsoft Office, Slack, browsers).",
			inspectCmd:    "ls -lh " + shellQuote(groupContainers),
			trackChildren: true,
		})
		cloudStorage := filepath.Join(homeDir, "Library", "CloudStorage")
		add(&watchedSpec{
			key:           cloudStorage,
			id:            "cloud_storage_local",
			category:      "cloud_storage",
			title:         "Cloud Drive Local Footprint (CloudStorage)",
			reclaimScope:  ScopeReview,
			detail:        "Locally pinned cloud files; evict downloads rather than deleting.",
			inspectCmd:    "ls -lh " + shellQuote(cloudStorage),
			trackChildren: true,
		})
		icloudDir := filepath.Join(homeDir, "Library", "Mobile Documents")
		add(&watchedSpec{
			key:           icloudDir,
			id:            "icloud_drive_local",
			category:      "cloud_storage",
			title:         "iCloud Drive Local Footprint",
			reclaimScope:  ScopeReview,
			detail:        "Locally downloaded iCloud Drive files; use Remove Download in Finder.",
			inspectCmd:    "ls -lh " + shellQuote(icloudDir),
			trackChildren: true,
		})
	}

	// System-level watched targets
	add(&watchedSpec{
		key:            "/Library/Developer/CoreSimulator/Volumes",
		id:             "system_simulator_runtimes",
		category:       "developer_cache",
		title:          "System Simulator Runtimes",
		reclaimScope:   ScopePartial,
		detail:         "Installed simulator runtime disk images; manage via xcrun simctl runtime.",
		inspectCmd:     "xcrun simctl runtime list",
		isCacheOrTrash: true,
	})
	add(&watchedSpec{
		key:          "/nix/store",
		id:           "nix_store",
		category:     "package_cache",
		title:        "Nix Store (/nix/store)",
		reclaimScope: ScopePartial,
		detail:       "Nix store paths; only unreferenced generations can be garbage-collected.",
		cleanupCmd:   "nix-collect-garbage -d",
	})
	add(&watchedSpec{
		key:            "/Library/Caches",
		id:             "system_library_caches",
		category:       "caches",
		title:          "System-Wide Caches (/Library/Caches)",
		reclaimScope:   ScopeReview,
		detail:         "System-level application and daemon caches.",
		inspectCmd:     "ls -lh " + shellQuote("/Library/Caches"),
		isCacheOrTrash: true,
		trackChildren:  true,
	})
	add(&watchedSpec{
		key:           "/Library/Logs",
		id:            "system_logs",
		category:      "logs",
		title:         "System Logs (/Library/Logs)",
		reclaimScope:  ScopeReview,
		detail:        "System-wide logs and crash reports.",
		inspectCmd:    "ls -lh " + shellQuote("/Library/Logs"),
		trackChildren: true,
	})
	add(&watchedSpec{
		key:           "/private/var/log",
		id:            "var_logs",
		category:      "logs",
		title:         "macOS System Logs (/private/var/log)",
		reclaimScope:  ScopeReview,
		detail:        "Daemon and unified log archives.",
		inspectCmd:    "ls -lh " + shellQuote("/private/var/log"),
		trackChildren: true,
	})
	add(&watchedSpec{
		key:          "/cores",
		id:           "core_dumps",
		category:     "logs",
		title:        "Process Core Dumps (/cores)",
		reclaimScope: ScopeReview,
		detail:       "Process core dump files.",
		inspectCmd:   "ls -lh /cores",
	})

	// External volume targets when scanning an external /Volumes/* disk or a subtree within one
	volRoot := ""
	if target.Kind == "external" {
		volRoot = normScan
	} else if target.IsDarwin && target.MountPoint != "/" && isWithin(target.MountPoint, target.VolumesDir) {
		volRoot = target.MountPoint
	}
	if volRoot != "" {
		trashes := filepath.Join(volRoot, ".Trashes")
		add(&watchedSpec{
			key:            trashes,
			id:             "volume_trashes",
			category:       "trash",
			title:          "Volume Trash (.Trashes)",
			reclaimScope:   ScopeReview,
			detail:         "Deleted files in this volume's .Trashes; empty via Finder while mounted.",
			inspectCmd:     "ls -la " + shellQuote(trashes),
			isCacheOrTrash: true,
		})
		spotlight := filepath.Join(volRoot, ".Spotlight-V100")
		add(&watchedSpec{
			key:            spotlight,
			id:             "volume_spotlight",
			category:       "system_index",
			title:          "Volume Spotlight Index (.Spotlight-V100)",
			reclaimScope:   ScopeReview,
			detail:         "Spotlight index for this volume; disable indexing if unwanted.",
			inspectCmd:     "mdutil -s " + shellQuote(volRoot),
			cleanupCmd:     "sudo mdutil -i off " + shellQuote(volRoot),
			isCacheOrTrash: true,
		})
		tempItems := filepath.Join(volRoot, ".TemporaryItems")
		add(&watchedSpec{
			key:            tempItems,
			id:             "volume_temp_items",
			category:       "caches",
			title:          "Volume Temporary Items (.TemporaryItems)",
			reclaimScope:   ScopeReview,
			detail:         "Staging and temporary items created by Finder/apps on this volume.",
			inspectCmd:     "ls -la " + shellQuote(tempItems),
			isCacheOrTrash: true,
		})
		backupDB := filepath.Join(volRoot, "Backups.backupdb")
		add(&watchedSpec{
			key:          backupDB,
			id:           "timemachine_backupdb",
			category:     "backups",
			title:        "Time Machine Backups (Backups.backupdb)",
			reclaimScope: ScopeReview,
			detail:       "Time Machine backup history on this external volume; manage snapshots with tmutil.",
			inspectCmd:   "tmutil listbackups -d " + shellQuote(volRoot),
		})
	}

	return out
}

func isExcludedArtifactRoot(dirPath, homeDir, targetKind string) bool {
	for _, sysPfx := range []string{
		"/System", "/usr", "/bin", "/sbin", "/Applications", "/Library",
		"/opt", "/nix", "/private/etc", "/private/var/db", "/private/var/vm",
		"/private/var/log", "/private/var/root", "/var/log", "/var/lib",
		"/var/cache", "/var/db",
	} {
		if isWithin(dirPath, sysPfx) {
			return true
		}
	}
	if targetKind == "boot" && (isWithin(dirPath, "/private") || isWithin(dirPath, "/var")) {
		return true
	}
	if homeDir != "" {
		if isWithin(dirPath, filepath.Join(homeDir, "Library")) || isWithin(dirPath, filepath.Join(homeDir, "Applications")) {
			return true
		}
	}
	base := filepath.Base(dirPath)
	return base == "Applications"
}

func detectArtifactKind(name, fullPath string, siblingNames map[string]bool, watchedKeys map[string]bool) string {
	clean := filepath.Clean(fullPath)
	if watchedKeys[clean] {
		return ""
	}
	switch name {
	case "node_modules":
		if siblingNames["package.json"] {
			return "node_modules"
		}
		return ""
	case "target":
		if siblingNames["Cargo.toml"] {
			return "rust-target"
		}
		if siblingNames["pom.xml"] {
			return "maven-target"
		}
		return ""
	case ".venv", "venv":
		if fi, err := os.Stat(filepath.Join(fullPath, "pyvenv.cfg")); err == nil && !fi.IsDir() {
			return "python-venv"
		}
		return ""
	case ".build":
		if siblingNames["Package.swift"] {
			return "swift-build"
		}
		return ""
	case "Pods":
		if siblingNames["Podfile"] {
			return "cocoapods"
		}
		return ""
	case "build":
		if siblingNames["build.gradle"] || siblingNames["build.gradle.kts"] || siblingNames["CMakeLists.txt"] {
			return "gradle-cmake-build"
		}
		return ""
	case ".next", ".nuxt", ".turbo", ".parcel-cache":
		return "js-build-cache"
	case ".terraform":
		return "terraform-providers"
	default:
		return ""
	}
}

type artifactMeta struct {
	title        string
	reclaimScope string
	detail       string
}

var artifactMetadata = map[string]artifactMeta{
	"node_modules":        {"Node.js Dependencies (node_modules)", ScopeFull, "Reinstall anytime with npm/yarn/pnpm install."},
	"rust-target":         {"Rust Build Artifacts (target/)", ScopeFull, "Recompile anytime with cargo build (or clean with cargo clean)."},
	"maven-target":        {"Maven Build Artifacts (target/)", ScopeFull, "Regenerable via mvn package."},
	"python-venv":         {"Python Virtual Environments (.venv / venv)", ScopeReview, "Recreate from pyproject.toml or requirements.txt."},
	"swift-build":         {"SwiftPM Build Artifacts (.build/)", ScopeFull, "Regenerate with swift build."},
	"cocoapods":           {"CocoaPods Directories (Pods/)", ScopeFull, "Regenerate with pod install."},
	"gradle-cmake-build":  {"Gradle / CMake Build Directories (build/)", ScopeFull, "Regenerable build output directory."},
	"js-build-cache":      {"Frontend Framework Caches (.next/.nuxt/.turbo/.parcel-cache)", ScopeFull, "Regenerable framework build caches."},
	"terraform-providers": {"Terraform Provider Caches (.terraform/)", ScopeFull, "Re-download providers via terraform init."},
}

// Min-heap for bounded top-N FileEntry tracking.
type fileHeap []FileEntry

func (h fileHeap) Len() int { return len(h) }
func (h fileHeap) Less(i, j int) bool {
	if h[i].AllocatedBytes != h[j].AllocatedBytes {
		return h[i].AllocatedBytes < h[j].AllocatedBytes
	}
	return h[i].Path > h[j].Path
}
func (h fileHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *fileHeap) Push(x any)   { *h = append(*h, x.(FileEntry)) }
func (h *fileHeap) Pop() any     { old := *h; n := len(old); item := old[n-1]; *h = old[:n-1]; return item }

func pushBoundedHeap(h *fileHeap, maxItems int, entry FileEntry) {
	if maxItems <= 0 {
		return
	}
	if h.Len() < maxItems {
		heap.Push(h, entry)
		return
	}
	if entry.AllocatedBytes > (*h)[0].AllocatedBytes {
		(*h)[0] = entry
		heap.Fix(h, 0)
	}
}

type watchEntry struct {
	acc    *watchedAcc
	bucket string
}

type dirWorkItem struct {
	path           string
	depth          int
	node           *dirNode
	watches        []watchEntry
	insideCache    bool
	insidePackage  bool
	insideArtifact *artifactAcc
	inCloud        bool
	inDotDir       bool
	inExcludedRoot bool
}

type workQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []dirWorkItem
	active int
}

func newWorkQueue(initial dirWorkItem) *workQueue {
	q := &workQueue{items: []dirWorkItem{initial}}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *workQueue) pop() (dirWorkItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && q.active > 0 {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return dirWorkItem{}, false
	}
	n := len(q.items) - 1
	item := q.items[n]
	q.items = q.items[:n]
	q.active++
	return item, true
}

func (q *workQueue) pushAndDone(children []dirWorkItem) {
	q.mu.Lock()
	if len(children) > 0 {
		q.items = append(q.items, children...)
	}
	q.active--
	if len(children) > 0 || (q.active == 0 && len(q.items) == 0) {
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

type inodeKey struct {
	dev uint64
	ino uint64
}

type hardlinkFile struct {
	key         inodeKey
	nlink       uint64
	isDataless  bool
	path        string
	name        string
	alloc       int64
	logical     int64
	modTime     time.Time
	insideCache bool
	inCloud     bool
	isSysOS     bool
	watches     []watchEntry
	artifact    *artifactAcc
	node        *dirNode
}

func initialAncestorFlags(normScan, homeDir, targetKind string) (insidePackage, inCloud, inDotDir, inExcludedRoot bool) {
	cur := filepath.Clean(normScan)
	for {
		base := filepath.Base(cur)
		if isPackageBundle(base) {
			insidePackage = true
		}
		if isCloudRootDir(cur) {
			inCloud = true
		}
		if isExcludedArtifactRoot(cur, homeDir, targetKind) {
			inExcludedRoot = true
		}
		if strings.HasPrefix(base, ".") && base != "." && base != ".." {
			inDotDir = true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return insidePackage, inCloud, inDotDir, inExcludedRoot
}

type watchDelta struct {
	acc    *watchedAcc
	bucket string
	alloc  int64
	logic  int64
	files  int64
	newest time.Time
}

func rollupTree(n *dirNode) {
	totAlloc := n.directAllocated
	totLogic := n.directLogical
	totFiles := n.directFiles
	for _, c := range n.children {
		rollupTree(c)
		totAlloc += c.totalAllocated
		totLogic += c.totalLogical
		totFiles += c.totalFiles
	}
	n.totalAllocated = totAlloc
	n.totalLogical = totLogic
	n.totalFiles = totFiles
}

func scanFilesystem(
	target *TargetSpec,
	config ScanConfig,
	watchedSpecs map[string]*watchedSpec,
	homeDir string,
	now time.Time,
) *scanResult {
	if now.IsZero() {
		now = time.Now()
	}
	rootName := target.DisplayName
	if target.Kind == "directory" {
		if b := filepath.Base(target.ScanPath); b != "" {
			rootName = b
		} else {
			rootName = target.ScanPath
		}
	}
	rootNode := &dirNode{
		name:     rootName,
		path:     target.ScanPath,
		depth:    0,
		children: map[string]*dirNode{},
	}

	watchedAccs := make(map[string]*watchedAcc, len(watchedSpecs))
	watchedKeys := make(map[string]bool, len(watchedSpecs))
	for k, sp := range watchedSpecs {
		watchedAccs[k] = &watchedAcc{
			spec:           sp,
			children:       map[string]int64{},
			hardlinkInodes: map[inodeKey]int64{},
		}
		watchedKeys[k] = true
	}

	normScan := filepath.Clean(target.ScanPath)
	var initialWatches []watchEntry
	for k, acc := range watchedAccs {
		if isWithin(normScan, k) {
			initialWatches = append(initialWatches, watchEntry{acc: acc, bucket: ""})
		}
	}

	initialCache := false
	for _, w := range initialWatches {
		if w.acc.spec.isCacheOrTrash {
			initialCache = true
			break
		}
	}

	initPkg, initCloud, initDot, initExcl := initialAncestorFlags(normScan, homeDir, target.Kind)
	initial := dirWorkItem{
		path:           target.ScanPath,
		depth:          0,
		node:           rootNode,
		watches:        initialWatches,
		insideCache:    initialCache,
		insidePackage:  initPkg,
		inCloud:        initCloud,
		inDotDir:       initDot,
		inExcludedRoot: initExcl,
	}

	var mu sync.Mutex
	var allHardlinks []hardlinkFile
	catStats := map[string][3]int64{}
	for _, c := range categoryOrder {
		catStats[c] = [3]int64{}
	}
	ageStats := map[string][2]int64{}
	for _, b := range ageBucketDefs {
		ageStats[b.key] = [2]int64{}
	}

	maxTracked := max(config.TopN, 30)
	largestHeap := &fileHeap{}
	installerHeap := &fileHeap{}
	staleHeap := &fileHeap{}
	heap.Init(largestHeap)
	heap.Init(installerHeap)
	heap.Init(staleHeap)

	staleFileMinDays := config.StaleDays
	if !config.StaleDaysExplicit && staleFileMinDays < 180 {
		staleFileMinDays = 180
	}

	var artifactAccs []*artifactAcc
	var dynWatched []*watchedAcc
	dupeCandidates := map[int64][]dupeCandidate{}
	var scannedAlloc, scannedLogic, filesScanned, dirsScanned, symlinksSkipped int64
	var hardlinksDeduped, hardlinkSavedBytes int64
	var datalessCount, datalessLogicBytes int64
	var permDeniedCount, otherErrCount int64
	var sampleErrPaths []string

	treeMaxDepth := config.MaxDepth + 1
	workers := max(config.Workers, 1)

	recordErr := func(p string, err error) {
		if errors.Is(err, os.ErrPermission) {
			permDeniedCount++
		} else {
			otherErrCount++
		}
		if len(sampleErrPaths) < 50 {
			sampleErrPaths = append(sampleErrPaths, p)
		}
	}

	q := newWorkQueue(initial)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				item, ok := q.pop()
				if !ok {
					return
				}

				entries, err := os.ReadDir(item.path)
				if err != nil {
					mu.Lock()
					dirsScanned++
					recordErr(item.path, err)
					mu.Unlock()
					q.pushAndDone(nil)
					continue
				}

				siblingNames := make(map[string]bool, len(entries))
				for _, e := range entries {
					siblingNames[e.Name()] = true
				}

				var nextItems []dirWorkItem
				var newArts []*artifactAcc
				var newDynWatched []*watchedAcc
				var hardlinks []hardlinkFile

				var dirAlloc, dirLogic, dirFiles int64
				var localSymlinks, localDatalessCount, localDatalessLogic int64
				localCat := map[string][3]int64{}
				localAge := map[string][2]int64{}
				localWatchDeltas := map[*watchedAcc]*watchDelta{}
				var localArtDeltaAlloc, localArtDeltaLogic, localArtDeltaFiles int64
				var localArtNewest time.Time
				localLargestHeap := &fileHeap{}
				heap.Init(localLargestHeap)
				var localInstallers, localStale []FileEntry
				var localDupes []dupeCandidate
				type errRec struct {
					path string
					err  error
				}
				var localErrs []errRec

				isSysOSDir := item.inExcludedRoot || isWithin(item.path, "/System") || isWithin(item.path, "/usr")

				for _, entry := range entries {
					ename := entry.Name()
					epath := filepath.Join(item.path, ename)

					if entry.Type()&os.ModeSymlink != 0 {
						localSymlinks++
						continue
					}
					fi, err := entry.Info()
					if err != nil {
						localErrs = append(localErrs, errRec{epath, err})
						continue
					}
					if fi.Mode()&os.ModeSymlink != 0 {
						localSymlinks++
						continue
					}

					meta, ok := statMeta(fi)
					if !ok {
						continue
					}

					if fi.IsDir() {
						if _, skip := target.SkipPaths[epath]; skip {
							continue
						}
						if _, ok := target.AllowedDevs[meta.dev]; !ok {
							continue
						}

						childDepth := item.depth + 1
						childWatches := make([]watchEntry, 0, len(item.watches)+1)
						for _, w := range item.watches {
							if w.bucket == "" && w.acc.spec.trackChildren {
								childWatches = append(childWatches, watchEntry{acc: w.acc, bucket: ename})
							} else {
								childWatches = append(childWatches, w)
							}
						}

						cleanEPath := filepath.Clean(epath)
						matchedAcc := watchedAccs[cleanEPath]
						if matchedAcc == nil && target.Kind == "external" && item.depth == 0 {
							lowerName := strings.ToLower(ename)
							if strings.HasSuffix(lowerName, ".backupbundle") || strings.HasSuffix(lowerName, ".sparsebundle") {
								spec := &watchedSpec{
									key:          cleanEPath,
									id:           "bundle_" + ename,
									category:     "backups",
									title:        fmt.Sprintf("Backup / Disk Bundle (%s)", ename),
									reclaimScope: ScopeReview,
									detail:       "Sparsebundle or Time Machine backup bundle on external volume.",
									inspectCmd:   "ls -lh " + shellQuote(cleanEPath),
								}
								matchedAcc = &watchedAcc{
									spec:           spec,
									children:       map[string]int64{},
									hardlinkInodes: map[inodeKey]int64{},
								}
								newDynWatched = append(newDynWatched, matchedAcc)
							}
						}
						if matchedAcc != nil {
							childWatches = append(childWatches, watchEntry{acc: matchedAcc, bucket: ""})
						}

						childInsideCache := item.insideCache || (matchedAcc != nil && matchedAcc.spec.isCacheOrTrash)
						childInCloud := item.inCloud || isCloudRootDir(cleanEPath)
						childIsPkg := item.insidePackage || isPackageBundle(ename)
						childExclRoot := item.inExcludedRoot || isExcludedArtifactRoot(cleanEPath, homeDir, target.Kind)

						childArt := item.insideArtifact
						if childArt != nil {
							if meta.modTime.After(localArtNewest) {
								localArtNewest = meta.modTime
							}
						} else if !childInsideCache && !childInCloud && !childIsPkg && !item.inDotDir && !childExclRoot {
							if artKind := detectArtifactKind(ename, cleanEPath, siblingNames, watchedKeys); artKind != "" {
								childArt = &artifactAcc{
									path:        cleanEPath,
									kind:        artKind,
									newestMtime: meta.modTime,
								}
								newArts = append(newArts, childArt)
							}
						}

						childInDot := item.inDotDir
						if childArt == nil && strings.HasPrefix(ename, ".") {
							childInDot = true
						}

						nextNode := item.node
						if childDepth <= treeMaxDepth && !item.node.isPackage {
							cn := &dirNode{
								name:      ename,
								path:      epath,
								depth:     childDepth,
								isPackage: isPackageBundle(ename),
								children:  map[string]*dirNode{},
							}
							item.node.children[ename] = cn
							nextNode = cn
						}

						nextItems = append(nextItems, dirWorkItem{
							path:           epath,
							depth:          childDepth,
							node:           nextNode,
							watches:        childWatches,
							insideCache:    childInsideCache,
							insidePackage:  childIsPkg,
							insideArtifact: childArt,
							inCloud:        childInCloud,
							inDotDir:       childInDot,
							inExcludedRoot: childExclRoot,
						})
						continue
					}

					if !fi.Mode().IsRegular() {
						continue
					}

					if meta.nlink > 1 {
						hardlinks = append(hardlinks, hardlinkFile{
							key:         inodeKey{dev: meta.dev, ino: meta.ino},
							nlink:       meta.nlink,
							isDataless:  meta.isDataless,
							path:        epath,
							name:        ename,
							alloc:       meta.allocatedBytes,
							logical:     meta.logicalBytes,
							modTime:     meta.modTime,
							insideCache: item.insideCache,
							inCloud:     item.inCloud,
							isSysOS:     isSysOSDir,
							watches:     item.watches,
							artifact:    item.insideArtifact,
							node:        item.node,
						})
						continue
					}

					if meta.isDataless || (meta.allocatedBytes == 0 && meta.logicalBytes >= 4096 && item.inCloud) {
						localDatalessCount++
						localDatalessLogic += meta.logicalBytes
						continue
					}

					alloc := meta.allocatedBytes
					logical := meta.logicalBytes
					dirAlloc += alloc
					dirLogic += logical
					dirFiles++

					cat := classifyExtension(ename)
					cs := localCat[cat]
					cs[0] += alloc
					cs[1] += logical
					cs[2]++
					localCat[cat] = cs

					mtimeISO, ageDays := formatAge(meta.modTime, now)
					ageKey := ageBucketForDays(ageDays)
					ab := localAge[ageKey]
					ab[0] += alloc
					ab[1]++
					localAge[ageKey] = ab

					for _, w := range item.watches {
						wd := localWatchDeltas[w.acc]
						if wd == nil {
							wd = &watchDelta{acc: w.acc, bucket: w.bucket}
							localWatchDeltas[w.acc] = wd
						}
						wd.alloc += alloc
						wd.logic += logical
						wd.files++
						if meta.modTime.After(wd.newest) {
							wd.newest = meta.modTime
						}
					}

					if item.insideArtifact != nil {
						localArtDeltaAlloc += alloc
						localArtDeltaLogic += logical
						localArtDeltaFiles++
						if meta.modTime.After(localArtNewest) {
							localArtNewest = meta.modTime
						}
					}

					needLargest := alloc > 0 && (localLargestHeap.Len() < maxTracked || alloc > (*localLargestHeap)[0].AllocatedBytes)
					needInstaller := alloc >= config.MinFileBytes && isInstallerName(ename) && !item.insideCache && !isSysOSDir
					needStale := alloc >= config.MinFileBytes && ageDays >= staleFileMinDays && !item.insideCache && !isSysOSDir && !isWithin(epath, "/Applications")
					if needLargest || needInstaller || needStale {
						fe := FileEntry{
							Path:           epath,
							AllocatedBytes: alloc,
							AllocatedHuman: formatBytes(alloc),
							LogicalBytes:   logical,
							LogicalHuman:   formatBytes(logical),
							MtimeISO:       mtimeISO,
							AgeDays:        ageDays,
							Category:       cat,
							IsSparse:       isSparseAllocation(logical, alloc),
						}
						if needLargest {
							pushBoundedHeap(localLargestHeap, maxTracked, fe)
						}
						if needInstaller {
							localInstallers = append(localInstallers, fe)
						}
						if needStale {
							localStale = append(localStale, fe)
						}
					}

					if !config.NoDupes && !item.insideCache && !item.inCloud && !isSysOSDir && alloc >= config.DupeMinBytes && logical >= config.DupeMinBytes {
						localDupes = append(localDupes, dupeCandidate{
							path:    epath,
							alloc:   alloc,
							logical: logical,
						})
					}
				}

				mu.Lock()
				dirsScanned++
				symlinksSkipped += localSymlinks
				datalessCount += localDatalessCount
				datalessLogicBytes += localDatalessLogic
				scannedAlloc += dirAlloc
				scannedLogic += dirLogic
				filesScanned += dirFiles

				item.node.directAllocated += dirAlloc
				item.node.directLogical += dirLogic
				item.node.directFiles += dirFiles

				for c, v := range localCat {
					cs := catStats[c]
					cs[0] += v[0]
					cs[1] += v[1]
					cs[2] += v[2]
					catStats[c] = cs
				}
				for ak, v := range localAge {
					ab := ageStats[ak]
					ab[0] += v[0]
					ab[1] += v[1]
					ageStats[ak] = ab
				}
				for _, wd := range localWatchDeltas {
					wd.acc.allocatedBytes += wd.alloc
					wd.acc.reclaimableBytes += wd.alloc
					wd.acc.logicalBytes += wd.logic
					wd.acc.fileCount += wd.files
					if wd.newest.After(wd.acc.newestMtime) {
						wd.acc.newestMtime = wd.newest
					}
					if wd.bucket != "" {
						wd.acc.children[wd.bucket] += wd.alloc
					} else {
						wd.acc.directBytes += wd.alloc
					}
				}
				if item.insideArtifact != nil {
					if localArtDeltaFiles > 0 {
						item.insideArtifact.allocatedBytes += localArtDeltaAlloc
						item.insideArtifact.reclaimableBytes += localArtDeltaAlloc
						item.insideArtifact.logicalBytes += localArtDeltaLogic
						item.insideArtifact.fileCount += localArtDeltaFiles
					}
					if localArtNewest.After(item.insideArtifact.newestMtime) {
						item.insideArtifact.newestMtime = localArtNewest
					}
				}
				for _, fe := range *localLargestHeap {
					pushBoundedHeap(largestHeap, maxTracked, fe)
				}
				for _, fe := range localInstallers {
					pushBoundedHeap(installerHeap, 25, fe)
				}
				for _, fe := range localStale {
					pushBoundedHeap(staleHeap, 25, fe)
				}
				for _, dc := range localDupes {
					dupeCandidates[dc.logical] = append(dupeCandidates[dc.logical], dc)
				}
				if len(newDynWatched) > 0 {
					dynWatched = append(dynWatched, newDynWatched...)
				}
				if len(newArts) > 0 {
					artifactAccs = append(artifactAccs, newArts...)
				}
				for _, er := range localErrs {
					recordErr(er.path, er.err)
				}
				if len(hardlinks) > 0 {
					allHardlinks = append(allHardlinks, hardlinks...)
				}
				mu.Unlock()

				q.pushAndDone(nextItems)
			}
		}()
	}
	wg.Wait()

	// Deduplicate hardlinked inodes deterministically after the walk so we know
	// whether every link belongs to a proposed cleanup target before counting savings.
	if len(allHardlinks) > 0 {
		byInode := map[inodeKey][]hardlinkFile{}
		for _, hl := range allHardlinks {
			byInode[hl.key] = append(byInode[hl.key], hl)
		}
		groups := make([][]hardlinkFile, 0, len(byInode))
		for _, links := range byInode {
			sort.Slice(links, func(i, j int) bool { return links[i].path < links[j].path })
			groups = append(groups, links)
		}
		sort.Slice(groups, func(i, j int) bool { return groups[i][0].path < groups[j][0].path })

		for _, links := range groups {
			first := links[0]
			var maxNlink uint64
			anyDataless := false
			anyCache := false
			anySysOS := false
			for _, l := range links {
				if l.nlink > maxNlink {
					maxNlink = l.nlink
				}
				if l.isDataless || (l.alloc == 0 && l.logical >= 4096 && l.inCloud) {
					anyDataless = true
				}
				if l.insideCache {
					anyCache = true
				}
				if l.isSysOS {
					anySysOS = true
				}
			}

			if len(links) > 1 {
				hardlinksDeduped += int64(len(links) - 1)
				hardlinkSavedBytes += int64(len(links)-1) * first.alloc
			}
			if anyDataless {
				datalessCount++
				datalessLogicBytes += first.logical
				continue
			}

			filesScanned++
			scannedAlloc += first.alloc
			scannedLogic += first.logical

			first.node.directAllocated += first.alloc
			first.node.directLogical += first.logical
			first.node.directFiles++

			cat := classifyExtension(first.name)
			cs := catStats[cat]
			cs[0] += first.alloc
			cs[1] += first.logical
			cs[2]++
			catStats[cat] = cs

			mtimeISO, ageDays := formatAge(first.modTime, now)
			ageKey := ageBucketForDays(ageDays)
			ab := ageStats[ageKey]
			ab[0] += first.alloc
			ab[1]++
			ageStats[ageKey] = ab

			isSparse := isSparseAllocation(first.logical, first.alloc)
			needLargest := first.alloc > 0 && (largestHeap.Len() < maxTracked || first.alloc > (*largestHeap)[0].AllocatedBytes)
			needInstaller := first.alloc >= config.MinFileBytes && isInstallerName(first.name) && !anyCache && !anySysOS
			needStale := first.alloc >= config.MinFileBytes && ageDays >= staleFileMinDays && !anyCache && !anySysOS && !isWithin(first.path, "/Applications")
			if needLargest || needInstaller || needStale {
				fe := FileEntry{
					Path:           first.path,
					AllocatedBytes: first.alloc,
					AllocatedHuman: formatBytes(first.alloc),
					LogicalBytes:   first.logical,
					LogicalHuman:   formatBytes(first.logical),
					MtimeISO:       mtimeISO,
					AgeDays:        ageDays,
					Category:       cat,
					IsSparse:       isSparse,
				}
				if needLargest {
					pushBoundedHeap(largestHeap, maxTracked, fe)
				}
				if needInstaller {
					pushBoundedHeap(installerHeap, 25, fe)
				}
				if needStale {
					pushBoundedHeap(staleHeap, 25, fe)
				}
			}

			// Hardlinked files (nlink > 1) are excluded from duplicate-file candidates because
			// removing a single path does not free shared blocks while other links remain.

			accCount := map[*watchedAcc]uint64{}
			accBuckets := map[*watchedAcc]map[string]bool{}
			accHasDirect := map[*watchedAcc]bool{}
			accNewest := map[*watchedAcc]time.Time{}
			artCount := map[*artifactAcc]uint64{}
			artNewest := map[*artifactAcc]time.Time{}

			for _, l := range links {
				for _, w := range l.watches {
					accCount[w.acc]++
					if w.bucket != "" {
						if accBuckets[w.acc] == nil {
							accBuckets[w.acc] = map[string]bool{}
						}
						accBuckets[w.acc][w.bucket] = true
					} else {
						accHasDirect[w.acc] = true
					}
					if l.modTime.After(accNewest[w.acc]) {
						accNewest[w.acc] = l.modTime
					}
				}
				if l.artifact != nil {
					artCount[l.artifact]++
					if l.modTime.After(artNewest[l.artifact]) {
						artNewest[l.artifact] = l.modTime
					}
				}
			}

			for acc, cnt := range accCount {
				acc.allocatedBytes += first.alloc
				acc.logicalBytes += first.logical
				acc.fileCount++
				if accNewest[acc].After(acc.newestMtime) {
					acc.newestMtime = accNewest[acc]
				}
				for b := range accBuckets[acc] {
					acc.children[b] += first.alloc
				}
				if accHasDirect[acc] && len(accBuckets[acc]) == 0 {
					acc.directBytes += first.alloc
				}
				acc.hardlinkInodes[first.key] = first.alloc
				if cnt >= maxNlink {
					acc.reclaimableBytes += first.alloc
				} else {
					acc.sharedHardlinkBytes += first.alloc
				}
			}

			for art, cnt := range artCount {
				art.allocatedBytes += first.alloc
				art.logicalBytes += first.logical
				art.fileCount++
				if artNewest[art].After(art.newestMtime) {
					art.newestMtime = artNewest[art]
				}
				if cnt >= maxNlink {
					art.reclaimableBytes += first.alloc
				} else {
					art.sharedHardlinkBytes += first.alloc
				}
			}
		}
	}

	rollupTree(rootNode)
	for _, dw := range dynWatched {
		watchedAccs[dw.spec.key] = dw
	}

	extractSorted := func(h *fileHeap, limit int) []FileEntry {
		res := make([]FileEntry, 0, h.Len())
		for h.Len() > 0 {
			res = append(res, heap.Pop(h).(FileEntry))
		}
		sort.Slice(res, func(i, j int) bool {
			if res[i].AllocatedBytes != res[j].AllocatedBytes {
				return res[i].AllocatedBytes > res[j].AllocatedBytes
			}
			return res[i].Path < res[j].Path
		})
		if limit > 0 && len(res) > limit {
			res = res[:limit]
		}
		return res
	}

	return &scanResult{
		rootNode:              rootNode,
		scannedAllocatedBytes: scannedAlloc,
		scannedLogicalBytes:   scannedLogic,
		filesScanned:          filesScanned,
		dirsScanned:           dirsScanned,
		symlinksSkipped:       symlinksSkipped,
		hardlinksDeduped:      hardlinksDeduped,
		hardlinkSavedBytes:    hardlinkSavedBytes,
		datalessFilesCount:    datalessCount,
		datalessLogicalBytes:  datalessLogicBytes,
		categoryStats:         catStats,
		ageStats:              ageStats,
		largestFiles:          extractSorted(largestHeap, config.TopN),
		installers:            extractSorted(installerHeap, 25),
		staleLargeFiles:       extractSorted(staleHeap, 25),
		watchedAccs:           watchedAccs,
		artifactAccs:          artifactAccs,
		dupeCandidates:        dupeCandidates,
		permissionDeniedCount: permDeniedCount,
		otherErrorCount:       otherErrCount,
		sampleErrorPaths:      sampleErrPaths,
	}
}

func partialSHA256(path string, fileSize int64) (string, bool) {
	const chunk = 65536
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:", fileSize)
	buf := make([]byte, chunk)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", false
	}
	h.Write(buf[:n])

	if fileSize > chunk {
		offset := fileSize - chunk
		if offset < chunk {
			offset = chunk
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", false
		}
		n2, err := io.ReadFull(f, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return "", false
		}
		h.Write(buf[:n2])
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func fullSHA256(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 1024*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func findDuplicateGroups(candidates map[int64][]dupeCandidate, maxGroups int, verifiedNonCoW bool) []DuplicateGroup {
	sizes := make([]int64, 0, len(candidates))
	for sz, list := range candidates {
		if len(list) >= 2 {
			sizes = append(sizes, sz)
		}
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] > sizes[j] })

	var groups []DuplicateGroup
	for _, sz := range sizes {
		items := candidates[sz]
		byPartial := map[string][]dupeCandidate{}
		for _, it := range items {
			if ph, ok := partialSHA256(it.path, sz); ok {
				byPartial[ph] = append(byPartial[ph], it)
			}
		}
		for _, pg := range byPartial {
			if len(pg) < 2 {
				continue
			}
			byFull := map[string][]dupeCandidate{}
			for _, it := range pg {
				if fh, ok := fullSHA256(it.path); ok {
					byFull[fh] = append(byFull[fh], it)
				}
			}
			for digest, dupes := range byFull {
				if len(dupes) < 2 {
					continue
				}
				sort.Slice(dupes, func(i, j int) bool { return dupes[i].path < dupes[j].path })
				var totalAlloc, maxSingle int64
				paths := make([]string, 0, len(dupes))
				pathAllocs := make([]int64, 0, len(dupes))
				for _, d := range dupes {
					totalAlloc += d.alloc
					if d.alloc > maxSingle {
						maxSingle = d.alloc
					}
					paths = append(paths, d.path)
					pathAllocs = append(pathAllocs, d.alloc)
				}
				estSavings := totalAlloc - maxSingle
				if estSavings <= 0 {
					continue
				}
				var reclaimPtr *int64
				reclaimHuman := ""
				if verifiedNonCoW {
					reclaimPtr = int64Ptr(estSavings)
					reclaimHuman = formatBytes(estSavings)
				}
				groups = append(groups, DuplicateGroup{
					SHA256:                digest,
					FileSizeBytes:         sz,
					FileSizeHuman:         formatBytes(sz),
					EstimatedSavingsBytes: estSavings,
					EstimatedSavingsHuman: formatBytes(estSavings),
					ReclaimableBytes:      reclaimPtr,
					ReclaimableHuman:      reclaimHuman,
					SavingsEstimated:      !verifiedNonCoW,
					Count:                 len(dupes),
					Paths:                 paths,
					pathAllocs:            pathAllocs,
				})
			}
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].EstimatedSavingsBytes != groups[j].EstimatedSavingsBytes {
			return groups[i].EstimatedSavingsBytes > groups[j].EstimatedSavingsBytes
		}
		return groups[i].Paths[0] < groups[j].Paths[0]
	})
	if maxGroups > 0 && len(groups) > maxGroups {
		groups = groups[:maxGroups]
	}
	return groups
}
