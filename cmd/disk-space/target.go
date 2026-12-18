package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

type TargetSpec struct {
	RawInput    string
	ScanPath    string
	StatPath    string
	MountPoint  string
	Kind        string // "boot" | "external" | "directory"
	DisplayName string
	AllowedDevs map[uint64]struct{}
	SkipPaths   map[string]struct{}
	IsDarwin    bool
	VolumesDir  string
}

var packageSuffixes = []string{
	".app",
	".photoslibrary",
	".sparsebundle",
	".backupbundle",
	".vmwarevm",
	".utm",
	".fcpbundle",
	".logicx",
	".xcarchive",
	".band",
}

var installerExtensions = []string{".dmg", ".pkg", ".iso", ".mpkg"}

var extToCategory = map[string]string{
	// video
	".mp4": "video", ".mov": "video", ".mkv": "video", ".avi": "video",
	".webm": "video", ".m4v": "video", ".flv": "video", ".wmv": "video",
	".m2ts": "video", ".mts": "video", ".prores": "video",
	// disk_images
	".dmg": "disk_images", ".iso": "disk_images", ".img": "disk_images",
	".pkg": "disk_images", ".mpkg": "disk_images", ".cdr": "disk_images",
	".toast": "disk_images",
	// archives
	".zip": "archives", ".tar": "archives", ".gz": "archives", ".tgz": "archives",
	".bz2": "archives", ".tbz2": "archives", ".xz": "archives", ".txz": "archives",
	".zst": "archives", ".7z": "archives", ".rar": "archives", ".lz4": "archives",
	".cab": "archives",
	// vm_containers
	".vmdk": "vm_containers", ".vdi": "vm_containers", ".qcow2": "vm_containers",
	".vhd": "vm_containers", ".vhdx": "vm_containers", ".raw": "vm_containers",
	".sparseimage": "vm_containers", ".ova": "vm_containers", ".ovf": "vm_containers",
	".box": "vm_containers",
	// ml_models
	".safetensors": "ml_models", ".gguf": "ml_models", ".ggml": "ml_models",
	".bin": "ml_models", ".pt": "ml_models", ".pth": "ml_models", ".ckpt": "ml_models",
	".onnx": "ml_models", ".mlmodel": "ml_models", ".mlpackage": "ml_models",
	".weights": "ml_models", ".h5": "ml_models", ".pb": "ml_models",
	// photos_images
	".jpg": "photos_images", ".jpeg": "photos_images", ".png": "photos_images",
	".heic": "photos_images", ".heif": "photos_images", ".cr2": "photos_images",
	".cr3": "photos_images", ".nef": "photos_images", ".arw": "photos_images",
	".dng": "photos_images", ".tiff": "photos_images", ".tif": "photos_images",
	".webp": "photos_images", ".gif": "photos_images", ".psd": "photos_images",
	".psb": "photos_images", ".svg": "photos_images", ".avif": "photos_images",
	// audio
	".mp3": "audio", ".wav": "audio", ".flac": "audio", ".aac": "audio",
	".m4a": "audio", ".aiff": "audio", ".aif": "audio", ".ogg": "audio",
	".opus": "audio", ".wma": "audio", ".alac": "audio",
	// databases
	".sqlite": "databases", ".sqlite3": "databases", ".db": "databases",
	".db-wal": "databases", ".sql": "databases", ".dump": "databases",
	".bak": "databases", ".mdb": "databases", ".accdb": "databases",
	".parquet": "databases", ".duckdb": "databases", ".rdb": "databases",
	// logs
	".log": "logs", ".crash": "logs", ".ips": "logs", ".diag": "logs",
	".spin": "logs", ".hang": "logs", ".trace": "logs",
	// code_text
	".py": "code_text", ".js": "code_text", ".ts": "code_text", ".tsx": "code_text",
	".jsx": "code_text", ".go": "code_text", ".rs": "code_text", ".rb": "code_text",
	".java": "code_text", ".c": "code_text", ".cpp": "code_text", ".h": "code_text",
	".hpp": "code_text", ".swift": "code_text", ".kt": "code_text", ".sh": "code_text",
	".zsh": "code_text", ".bash": "code_text", ".json": "code_text", ".yaml": "code_text",
	".yml": "code_text", ".toml": "code_text", ".xml": "code_text", ".md": "code_text",
	".txt": "code_text", ".csv": "code_text", ".html": "code_text", ".css": "code_text",
	".scss": "code_text",
}

var categoryOrder = []string{
	"video", "disk_images", "archives", "vm_containers", "ml_models",
	"photos_images", "audio", "databases", "logs", "code_text", "other",
}

// formatBytes formats byte counts in 1000-based decimal SI units matching macOS Finder.
func formatBytes(n int64) string {
	sign := ""
	var absVal float64
	if n < 0 {
		sign = "-"
		if n == math.MinInt64 {
			absVal = float64(math.MaxInt64)
		} else {
			absVal = float64(-n)
		}
	} else {
		absVal = float64(n)
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	idx := 0
	for idx < len(units)-1 && absVal >= 1000.0 {
		absVal /= 1000.0
		idx++
	}
	if idx == 0 {
		return fmt.Sprintf("%s%d B", sign, int64(absVal))
	}
	rounded := math.Round(absVal*10) / 10
	if rounded >= 1000.0 && idx < len(units)-1 {
		absVal /= 1000.0
		idx++
	}
	return fmt.Sprintf("%s%.1f %s", sign, absVal, units[idx])
}

// shellQuote quotes s safely for POSIX shells using single-quote escaping.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte("_./:@%+=,-", c) >= 0) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func isWithin(path, root string) bool {
	np := filepath.Clean(path)
	nr := filepath.Clean(root)
	if np == nr {
		return true
	}
	if nr == string(filepath.Separator) {
		return strings.HasPrefix(np, string(filepath.Separator))
	}
	return strings.HasPrefix(np, nr+string(filepath.Separator))
}

func mountPointFor(path string) string {
	cur, err := filepath.Abs(path)
	if err != nil {
		cur = filepath.Clean(path)
	}
	for {
		parent := filepath.Dir(cur)
		if cur == parent || isMountPoint(cur) {
			return cur
		}
		cur = parent
	}
}

func isNonCopyOnWriteFS(fsType string) bool {
	switch strings.ToLower(strings.TrimSpace(fsType)) {
	case "ext2", "ext3", "ext4", "tmpfs", "hfs", "hfs+", "hfsplus",
		"exfat", "msdos", "vfat", "fat", "fat32", "ntfs", "ntfs3":
		return true
	default:
		return false
	}
}

func isSparseAllocation(logicalBytes, allocatedBytes int64) bool {
	if logicalBytes <= 0 {
		return false
	}
	threshold := int64(float64(logicalBytes) * 0.85)
	return allocatedBytes < threshold
}

func classifyExtension(filename string) string {
	lower := strings.ToLower(filename)
	for _, suf := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"} {
		if strings.HasSuffix(lower, suf) {
			return "archives"
		}
	}
	ext := filepath.Ext(lower)
	if cat, ok := extToCategory[ext]; ok {
		return cat
	}
	return "other"
}

func isInstallerName(filename string) bool {
	lower := strings.ToLower(filename)
	for _, ext := range installerExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isPackageBundle(name string) bool {
	lower := strings.ToLower(name)
	for _, suf := range packageSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func isCloudRootDir(dirPath string) bool {
	norm := filepath.Clean(dirPath)
	cloud1 := string(filepath.Separator) + filepath.Join("Library", "CloudStorage")
	cloud2 := string(filepath.Separator) + filepath.Join("Library", "Mobile Documents")
	return strings.HasSuffix(norm, cloud1) || strings.HasSuffix(norm, cloud2)
}

func buildWalkBoundaries(
	scanPath string,
	kind string,
	isDarwin bool,
	rootDev uint64,
	hasDataDev bool,
	dataDev uint64,
) (map[uint64]struct{}, map[string]struct{}) {
	allowed := map[uint64]struct{}{rootDev: {}}
	skip := map[string]struct{}{}

	if kind == "boot" {
		if isDarwin {
			if hasDataDev {
				allowed[dataDev] = struct{}{}
			}
			for _, p := range []string{"/Volumes", "/System/Volumes", "/dev", "/net", "/home", "/.vol"} {
				skip[p] = struct{}{}
			}
			return allowed, skip
		}
		for _, p := range []string{"/proc", "/sys", "/dev", "/run"} {
			skip[p] = struct{}{}
		}
		return allowed, skip
	}

	if isDarwin && (scanPath == "/System" || isWithin("/System/Volumes", scanPath)) {
		skip["/System/Volumes"] = struct{}{}
	}
	return allowed, skip
}

func expandUserPath(raw string) string {
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		home, err := os.UserHomeDir()
		if err == nil && home != "" {
			if raw == "~" {
				return home
			}
			return filepath.Join(home, raw[2:])
		}
	}
	return raw
}

func resolveTarget(rawTarget string, runSystemChecks bool, volumesDir string, isDarwin bool) (*TargetSpec, error) {
	rawInput := rawTarget
	if rawInput == "" {
		rawInput = "/"
	}

	resolved := ""
	if rawTarget == "" {
		resolved = "/"
	} else {
		expanded := expandUserPath(rawTarget)
		if absExp, err := filepath.Abs(expanded); err == nil {
			expanded = absExp
		}
		if _, err := os.Lstat(expanded); err == nil {
			if rp, err := filepath.EvalSymlinks(expanded); err == nil {
				resolved = rp
			} else {
				resolved = expanded
			}
		} else {
			volCand := filepath.Join(volumesDir, rawTarget)
			if _, err := os.Lstat(volCand); err == nil {
				if rp, err := filepath.EvalSymlinks(volCand); err == nil {
					resolved = rp
				} else if absVol, err := filepath.Abs(volCand); err == nil {
					resolved = absVol
				}
			} else if entries, err := os.ReadDir(volumesDir); err == nil {
				lowerTarget := strings.ToLower(rawTarget)
				for _, entry := range entries {
					if strings.ToLower(entry.Name()) == lowerTarget {
						cand := filepath.Join(volumesDir, entry.Name())
						if rp, err := filepath.EvalSymlinks(cand); err == nil {
							resolved = rp
						} else if absC, err := filepath.Abs(cand); err == nil {
							resolved = absC
						}
						break
					}
				}
			}
		}
	}

	if resolved == "" {
		avail := listVolumes(runSystemChecks, volumesDir)
		lowerInput := strings.ToLower(rawInput)
		for _, v := range avail {
			if strings.ToLower(v.Name) == lowerInput {
				if rp, err := filepath.EvalSymlinks(v.MountPoint); err == nil {
					resolved = rp
					break
				}
			}
		}
		if resolved == "" {
			var names []string
			for _, v := range avail {
				names = append(names, fmt.Sprintf("%s (%s)", v.Name, v.MountPoint))
			}
			availStr := "none"
			if len(names) > 0 {
				availStr = strings.Join(names, ", ")
			}
			return nil, fmt.Errorf("target not found: %q (available volumes: %s)", rawInput, availStr)
		}
	}

	fi, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("cannot stat target %s: %w", resolved, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("target is not a directory: %s", resolved)
	}

	normVols := volumesDir
	if rp, err := filepath.EvalSymlinks(volumesDir); err == nil {
		normVols = rp
	}

	kind := "directory"
	if resolved == "/" {
		kind = "boot"
	} else if isMountPoint(resolved) || (isWithin(resolved, normVols) && filepath.Dir(resolved) == normVols) {
		kind = "external"
	}

	statPath := resolved
	if isDarwin && kind == "boot" {
		if _, err := os.Stat("/System/Volumes/Data"); err == nil {
			statPath = "/System/Volumes/Data"
		}
	}

	mountPt := resolved
	if kind == "directory" {
		mountPt = mountPointFor(statPath)
	}

	meta, ok := statMeta(fi)
	if !ok {
		return nil, fmt.Errorf("cannot read device metadata for %s", resolved)
	}

	var dataDev uint64
	hasDataDev := false
	if isDarwin && kind == "boot" {
		if dfi, err := os.Stat("/System/Volumes/Data"); err == nil {
			if dm, ok := statMeta(dfi); ok {
				dataDev = dm.dev
				hasDataDev = true
			}
		}
	}

	allowedDevs, skipPaths := buildWalkBoundaries(resolved, kind, isDarwin, meta.dev, hasDataDev, dataDev)

	displayName := filepath.Base(resolved)
	if displayName == "" || displayName == "/" {
		if isDarwin {
			displayName = "Macintosh HD"
		} else {
			displayName = "/"
		}
	}
	if kind == "boot" && isDarwin {
		displayName = "Macintosh HD"
		if entries, err := os.ReadDir(volumesDir); err == nil {
			for _, e := range entries {
				if e.Type()&os.ModeSymlink != 0 {
					if rp, err := filepath.EvalSymlinks(filepath.Join(volumesDir, e.Name())); err == nil && rp == "/" {
						displayName = e.Name()
						break
					}
				}
			}
		}
	}

	return &TargetSpec{
		RawInput:    rawInput,
		ScanPath:    resolved,
		StatPath:    statPath,
		MountPoint:  mountPt,
		Kind:        kind,
		DisplayName: displayName,
		AllowedDevs: allowedDevs,
		SkipPaths:   skipPaths,
		IsDarwin:    isDarwin,
		VolumesDir:  normVols,
	}, nil
}
