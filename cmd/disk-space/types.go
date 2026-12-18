package main

const (
	SchemaVersion = "1.0"
	SFDataless    = 0x40000000
)

const (
	ScopeFull    = "full"
	ScopePartial = "partial"
	ScopeReview  = "review"
)

type VolumeListing struct {
	Name        string  `json:"name"`
	MountPoint  string  `json:"mount_point"`
	StatPath    string  `json:"stat_path"`
	Kind        string  `json:"kind"`
	Filesystem  string  `json:"filesystem"`
	Device      string  `json:"device"`
	BusProtocol string  `json:"bus_protocol"`
	Internal    *bool   `json:"internal"`
	TotalBytes  int64   `json:"total_bytes"`
	TotalHuman  string  `json:"total_human"`
	UsedBytes   int64   `json:"used_bytes"`
	UsedHuman   string  `json:"used_human"`
	FreeBytes   int64   `json:"free_bytes"`
	FreeHuman   string  `json:"free_human"`
	UsedPercent float64 `json:"used_percent"`
}

type APFSVolumeInfo struct {
	Name               string   `json:"name"`
	DeviceID           string   `json:"device_id"`
	Roles              []string `json:"roles"`
	CapacityInUseBytes int64    `json:"capacity_in_use_bytes"`
	CapacityInUseHuman string   `json:"capacity_in_use_human"`
}

type APFSInfo struct {
	ContainerRef         string           `json:"container_ref"`
	ContainerSizeBytes   int64            `json:"container_size_bytes"`
	ContainerSizeHuman   string           `json:"container_size_human"`
	ContainerFreeBytes   int64            `json:"container_free_bytes"`
	ContainerFreeHuman   string           `json:"container_free_human"`
	SiblingVolumesBytes  int64            `json:"sibling_volumes_bytes"`
	SiblingVolumesHuman  string           `json:"sibling_volumes_human"`
	Volumes              []APFSVolumeInfo `json:"volumes"`
	Snapshots            []string         `json:"snapshots"`
	TimeMachineSnapshots []string         `json:"time_machine_snapshots"`
	OSUpdateSnapshots    []string         `json:"os_update_snapshots"`
}

type DockerRow struct {
	Type             string `json:"type"`
	TotalCount       string `json:"total_count"`
	Active           string `json:"active"`
	SizeStr          string `json:"size_str"`
	SizeBytes        int64  `json:"size_bytes"`
	ReclaimableStr   string `json:"reclaimable_str"`
	ReclaimableBytes int64  `json:"reclaimable_bytes"`
}

type ExcludedSystemPath struct {
	Path           string `json:"path"`
	Label          string `json:"label"`
	AllocatedBytes int64  `json:"allocated_bytes"`
	AllocatedHuman string `json:"allocated_human"`
}

type VolumeSummary struct {
	TargetInput                    string               `json:"target_input"`
	ScanPath                       string               `json:"scan_path"`
	StatPath                       string               `json:"stat_path"`
	Kind                           string               `json:"kind"`
	Name                           string               `json:"name"`
	Filesystem                     string               `json:"filesystem"`
	Device                         string               `json:"device"`
	MacOSVersion                   string               `json:"macos_version,omitempty"`
	TotalBytes                     int64                `json:"total_bytes"`
	TotalHuman                     string               `json:"total_human"`
	UsedBytes                      int64                `json:"used_bytes"`
	UsedHuman                      string               `json:"used_human"`
	FreeBytes                      int64                `json:"free_bytes"`
	FreeHuman                      string               `json:"free_human"`
	UsedPercent                    float64              `json:"used_percent"`
	PurgeableBytes                 *int64               `json:"purgeable_bytes,omitempty"`
	PurgeableHuman                 string               `json:"purgeable_human,omitempty"`
	ScannedAllocatedBytes          int64                `json:"scanned_allocated_bytes"`
	ScannedAllocatedHuman          string               `json:"scanned_allocated_human"`
	ScannedLogicalBytes            int64                `json:"scanned_logical_bytes"`
	ScannedLogicalHuman            string               `json:"scanned_logical_human"`
	FilesScanned                   int64                `json:"files_scanned"`
	DirsScanned                    int64                `json:"dirs_scanned"`
	SymlinksSkipped                int64                `json:"symlinks_skipped"`
	HardlinksDeduped               int64                `json:"hardlinks_deduped"`
	HardlinkSavedBytes             int64                `json:"hardlink_saved_bytes"`
	DatalessFilesCount             int64                `json:"dataless_files_count"`
	DatalessLogicalBytes           int64                `json:"dataless_logical_bytes"`
	DatalessLogicalHuman           string               `json:"dataless_logical_human"`
	UnaccountedBytes               int64                `json:"unaccounted_bytes"`
	UnaccountedHuman               string               `json:"unaccounted_human"`
	CloneOrCompressionOverlap      int64                `json:"clone_or_compression_overlap_bytes"`
	CloneOrCompressionOverlapHuman string               `json:"clone_or_compression_overlap_human"`
	APFS                           *APFSInfo            `json:"apfs,omitempty"`
	Docker                         []DockerRow          `json:"docker,omitempty"`
	ExcludedSystemPaths            []ExcludedSystemPath `json:"excluded_system_paths,omitempty"`
}

type TreeNode struct {
	Name             string      `json:"name"`
	Path             string      `json:"path"`
	SizeBytes        int64       `json:"size_bytes"`
	SizeHuman        string      `json:"size_human"`
	LogicalBytes     int64       `json:"logical_bytes"`
	PercentOfScanned float64     `json:"percent_of_scanned"`
	FileCount        int64       `json:"file_count"`
	IsPackage        bool        `json:"is_package"`
	Unclassified     bool        `json:"unclassified"`
	OtherBytes       int64       `json:"other_bytes"`
	OtherHuman       string      `json:"other_human"`
	OtherCount       int64       `json:"other_count"`
	Children         []*TreeNode `json:"children"`
}

type CategoryStat struct {
	Category         string  `json:"category"`
	AllocatedBytes   int64   `json:"allocated_bytes"`
	AllocatedHuman   string  `json:"allocated_human"`
	LogicalBytes     int64   `json:"logical_bytes"`
	PercentOfScanned float64 `json:"percent_of_scanned"`
	FileCount        int64   `json:"file_count"`
}

type AgeBucket struct {
	Bucket           string  `json:"bucket"`
	Label            string  `json:"label"`
	AllocatedBytes   int64   `json:"allocated_bytes"`
	AllocatedHuman   string  `json:"allocated_human"`
	PercentOfScanned float64 `json:"percent_of_scanned"`
	FileCount        int64   `json:"file_count"`
}

type FileEntry struct {
	Path           string `json:"path"`
	AllocatedBytes int64  `json:"allocated_bytes"`
	AllocatedHuman string `json:"allocated_human"`
	LogicalBytes   int64  `json:"logical_bytes"`
	LogicalHuman   string `json:"logical_human"`
	MtimeISO       string `json:"mtime_iso"`
	AgeDays        int    `json:"age_days"`
	Category       string `json:"category"`
	IsSparse       bool   `json:"is_sparse"`
}

type FindingPath struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SizeHuman string `json:"size_human"`
	AgeDays   *int   `json:"age_days,omitempty"`
	Stale     bool   `json:"stale"`
}

type Finding struct {
	ID               string        `json:"id"`
	Category         string        `json:"category"`
	Title            string        `json:"title"`
	ReclaimScope     string        `json:"reclaim_scope"`
	ObservedBytes    int64         `json:"observed_bytes"`
	ObservedHuman    string        `json:"observed_human"`
	ReclaimableBytes *int64        `json:"reclaimable_bytes,omitempty"`
	ReclaimableHuman string        `json:"reclaimable_human,omitempty"`
	ItemCount        int64         `json:"item_count"`
	Detail           string        `json:"detail"`
	InspectCommand   string        `json:"inspect_command,omitempty"`
	CleanupCommand   string        `json:"cleanup_command,omitempty"`
	Paths            []FindingPath `json:"paths"`
}

type DuplicateGroup struct {
	SHA256                string   `json:"sha256"`
	FileSizeBytes         int64    `json:"file_size_bytes"`
	FileSizeHuman         string   `json:"file_size_human"`
	EstimatedSavingsBytes int64    `json:"estimated_savings_bytes"`
	EstimatedSavingsHuman string   `json:"estimated_savings_human"`
	ReclaimableBytes      *int64   `json:"reclaimable_bytes,omitempty"`
	ReclaimableHuman      string   `json:"reclaimable_human,omitempty"`
	SavingsEstimated      bool     `json:"savings_estimated,omitempty"`
	Count                 int      `json:"count"`
	Paths                 []string `json:"paths"`
	pathAllocs            []int64
}

type AccessIssues struct {
	PermissionDeniedCount int64    `json:"permission_denied_count"`
	OtherErrorCount       int64    `json:"other_error_count"`
	SamplePaths           []string `json:"sample_paths"`
	SystemNotes           []string `json:"system_notes"`
}

type UnclassifiedHotspot struct {
	Path             string  `json:"path"`
	AllocatedBytes   int64   `json:"allocated_bytes"`
	AllocatedHuman   string  `json:"allocated_human"`
	UnexplainedBytes int64   `json:"unexplained_bytes"`
	UnexplainedHuman string  `json:"unexplained_human"`
	PercentOfScanned float64 `json:"percent_of_scanned"`
	FileCount        int64   `json:"file_count"`
}

type AIHints struct {
	DiskPressure              string                `json:"disk_pressure"`
	VerifiedReclaimableBytes  int64                 `json:"verified_reclaimable_bytes"`
	VerifiedReclaimableHuman  string                `json:"verified_reclaimable_human"`
	ReviewObservedBytes       int64                 `json:"review_observed_bytes"`
	ReviewObservedHuman       string                `json:"review_observed_human"`
	UnclassifiedHotspots      []UnclassifiedHotspot `json:"unclassified_hotspots"`
	UnaccountedSpaceDiagnosis []string              `json:"unaccounted_space_diagnosis"`
	RecommendedFollowUps      []string              `json:"recommended_follow_ups"`
}

type ScanConfigSnapshot struct {
	TopN         int   `json:"top_n"`
	MaxDepth     int   `json:"max_depth"`
	MinDirBytes  int64 `json:"min_dir_bytes"`
	MinFileBytes int64 `json:"min_file_bytes"`
	StaleDays    int   `json:"stale_days"`
	DupeMinBytes int64 `json:"dupe_min_bytes"`
	DupesEnabled bool  `json:"dupes_enabled"`
	Workers      int   `json:"workers"`
}

type Report struct {
	SchemaVersion       string             `json:"schema_version"`
	GeneratedAt         string             `json:"generated_at"`
	Hostname            string             `json:"hostname"`
	OS                  string             `json:"os"`
	ScanDurationSeconds float64            `json:"scan_duration_seconds"`
	ScanConfig          ScanConfigSnapshot `json:"scan_config"`
	Volume              VolumeSummary      `json:"volume"`
	SpaceTree           *TreeNode          `json:"space_tree"`
	Findings            []Finding          `json:"findings"`
	LargestFiles        []FileEntry        `json:"largest_files"`
	FileCategories      []CategoryStat     `json:"file_categories"`
	AgeDistribution     []AgeBucket        `json:"age_distribution"`
	DuplicateGroups     []DuplicateGroup   `json:"duplicate_groups"`
	AccessIssues        AccessIssues       `json:"access_issues"`
	AIAnalysisHints     AIHints            `json:"ai_analysis_hints"`
}
