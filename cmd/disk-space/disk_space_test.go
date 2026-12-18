package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func evalTempDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	rp, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return raw
	}
	return rp
}

func writeSizedFile(t *testing.T, path string, sizeBytes int, fill byte) int64 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	data := bytes.Repeat([]byte{fill}, sizeBytes)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	m, ok := statMeta(fi)
	if !ok {
		t.Fatalf("statMeta failed for %s", path)
	}
	return m.allocatedBytes
}

func testConfig(overrides func(*ScanConfig)) ScanConfig {
	cfg := ScanConfig{
		TopN:           20,
		MaxDepth:       4,
		MinDirBytes:    4096,
		MinFileBytes:   4096,
		StaleDays:      30,
		DupeMinBytes:   200_000,
		NoDupes:        true,
		NoSystemChecks: true,
		Quiet:          true,
		Workers:        4,
	}
	if overrides != nil {
		overrides(&cfg)
	}
	return cfg
}

func findFinding(findings []Finding, id string) (Finding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

func TestShellQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/Volumes/Backup", "/Volumes/Backup"},
		{"/Volumes/Backup Drive", "'/Volumes/Backup Drive'"},
		{"/Volumes/Parker's Drive", `'/Volumes/Parker'\''s Drive'`},
		{"/tmp/$HOME;`rm -rf /`", "'/tmp/$HOME;`rm -rf /`'"},
		{"/tmp/line1\nline2", "'/tmp/line1\nline2'"},
		{"", "''"},
	}
	for _, tc := range cases {
		if got := shellQuote(tc.in); got != tc.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatBytesAndSparseHelper(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{999, "999 B"},
		{1000, "1.0 KB"},
		{1_500_000, "1.5 MB"},
		{2_500_000_000, "2.5 GB"},
		{1_250_000_000_000, "1.2 TB"},
		{-2000, "-2.0 KB"},
		{999_999, "1.0 MB"},
	}
	for _, tc := range cases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if !isSparseAllocation(5_000_000, 16384) {
		t.Errorf("expected sparse for 16384 / 5_000_000")
	}
	if isSparseAllocation(5_000_000, 5_000_000) {
		t.Errorf("expected non-sparse for equal sizes")
	}
	if isSparseAllocation(0, 0) {
		t.Errorf("expected non-sparse for zero-byte file")
	}
	if !isSparseAllocation(100_000, 84_999) {
		t.Errorf("expected sparse below 85%% threshold")
	}
	if isSparseAllocation(100_000, 85_000) {
		t.Errorf("expected non-sparse at 85%% threshold")
	}
}

func TestWalkBoundaries(t *testing.T) {
	devs, skips := buildWalkBoundaries("/", "boot", true, 10, true, 20)
	if _, ok := devs[10]; !ok {
		t.Fatalf("missing rootDev 10")
	}
	if _, ok := devs[20]; !ok {
		t.Fatalf("missing dataDev 20")
	}
	for _, p := range []string{"/Volumes", "/System/Volumes", "/dev", "/net", "/home", "/.vol"} {
		if _, ok := skips[p]; !ok {
			t.Errorf("expected macOS boot skip path %s", p)
		}
	}

	devsLinux, skipsLinux := buildWalkBoundaries("/", "boot", false, 10, false, 0)
	if len(devsLinux) != 1 {
		t.Errorf("expected 1 dev on linux boot, got %d", len(devsLinux))
	}
	if _, ok := skipsLinux["/home"]; ok {
		t.Errorf("linux boot must not skip /home")
	}
	for _, p := range []string{"/proc", "/sys", "/dev", "/run"} {
		if _, ok := skipsLinux[p]; !ok {
			t.Errorf("expected linux boot skip path %s", p)
		}
	}

	devsExt, skipsExt := buildWalkBoundaries("/Volumes/Backup", "external", true, 30, true, 20)
	if _, ok := devsExt[30]; !ok || len(devsExt) != 1 {
		t.Errorf("external volume should only allow dev 30, got %v", devsExt)
	}
	if len(skipsExt) != 0 {
		t.Errorf("expected empty skips for external volume, got %v", skipsExt)
	}

	devsSub, skipsSub := buildWalkBoundaries("/Users/alice", "directory", true, 20, false, 0)
	if _, ok := devsSub[20]; !ok || len(devsSub) != 1 || len(skipsSub) != 0 {
		t.Errorf("unexpected sub boundary: devs=%v skips=%v", devsSub, skipsSub)
	}
}

func TestPlistAndSystemParsers(t *testing.T) {
	apfsDiskutil := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>VolumeName</key><string>Macintosh HD</string>
  <key>FilesystemType</key><string>apfs</string>
  <key>DeviceIdentifier</key><string>disk3s5</string>
  <key>DeviceNode</key><string>/dev/disk3s5</string>
  <key>Internal</key><true/>
  <key>APFSContainerSize</key><integer>1000000000000</integer>
  <key>APFSContainerFree</key><integer>0</integer>
  <key>PurgeableSpace</key><integer>15000000000</integer>
</dict>
</plist>`)
	info, err := parseDiskutilInfo(apfsDiskutil)
	if err != nil {
		t.Fatalf("parseDiskutilInfo: %v", err)
	}
	if plistString(info, "VolumeName") != "Macintosh HD" {
		t.Errorf("unexpected VolumeName: %v", info["VolumeName"])
	}
	if cFree, ok := plistInt64(info, "APFSContainerFree"); !ok || cFree != 0 {
		t.Errorf("expected APFSContainerFree == 0, got %d (ok=%v)", cFree, ok)
	}
	if internal, ok := plistBool(info, "Internal"); !ok || !internal {
		t.Errorf("expected Internal == true")
	}

	apfsList := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Containers</key>
  <array>
    <dict>
      <key>ContainerReference</key><string>disk3</string>
      <key>CapacityCeiling</key><integer>1000000000000</integer>
      <key>CapacityFree</key><integer>120000000000</integer>
      <key>Volumes</key>
      <array>
        <dict>
          <key>DeviceIdentifier</key><string>disk3s1</string>
          <key>Name</key><string>Macintosh HD</string>
          <key>Roles</key><array><string>System</string></array>
          <key>CapacityInUse</key><integer>11000000000</integer>
        </dict>
        <dict>
          <key>DeviceIdentifier</key><string>disk3s5</string>
          <key>Name</key><string>Data</string>
          <key>Roles</key><array><string>Data</string></array>
          <key>CapacityInUse</key><integer>850000000000</integer>
        </dict>
        <dict>
          <key>DeviceIdentifier</key><string>disk3s6</string>
          <key>Name</key><string>VM</string>
          <key>Roles</key><array><string>VM</string></array>
          <key>CapacityInUse</key><integer>4000000000</integer>
        </dict>
        <dict>
          <key>DeviceIdentifier</key><string>disk3s2</string>
          <key>Name</key><string>Preboot</string>
          <key>Roles</key><array><string>Preboot</string></array>
          <key>CapacityInUse</key><integer>2500000000</integer>
        </dict>
      </array>
    </dict>
  </array>
</dict>
</plist>`)
	apfsInfo, err := parseAPFSList(apfsList, "disk3s5", true)
	if err != nil || apfsInfo == nil {
		t.Fatalf("parseAPFSList: err=%v info=%v", err, apfsInfo)
	}
	if apfsInfo.ContainerRef != "disk3" || apfsInfo.SiblingVolumesBytes != 6_500_000_000 {
		t.Errorf("unexpected apfsInfo: %+v", apfsInfo)
	}

	snapPlist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Snapshots</key>
  <array>
    <dict><key>SnapshotName</key><string>com.apple.os.update-ABCD</string></dict>
    <dict><key>SnapshotName</key><string>com.apple.TimeMachine.2026-12-16-100000.local</string></dict>
  </array>
</dict>
</plist>`)
	snaps, err := parseAPFSSnapshots(snapPlist)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("parseAPFSSnapshots: err=%v snaps=%v", err, snaps)
	}

	tmOut := "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-16-100000.local\ncom.apple.TimeMachine.2026-12-17-100000.local\n"
	tm := parseTmutilSnapshots(tmOut)
	if len(tm) != 2 {
		t.Errorf("expected 2 tmutil snapshots, got %v", tm)
	}

	dockerNDJSON := `{"Active":"2","Reclaimable":"4.5GB (50%)","Size":"9.0GB","TotalCount":"6","Type":"Images"}` + "\n" +
		`{"Active":"0","Reclaimable":"1.2GB (100%)","Size":"1.2GB","TotalCount":"3","Type":"Build Cache"}` + "\n"
	rows, err := parseDockerDF(dockerNDJSON)
	if err != nil || len(rows) != 2 {
		t.Fatalf("parseDockerDF: err=%v rows=%v", err, rows)
	}
	if rows[0].ReclaimableBytes != 4_500_000_000 || rows[1].SizeBytes != 1_200_000_000 {
		t.Errorf("unexpected docker rows: %+v", rows)
	}

	mounts := "sysfs /sys sysfs rw 0 0\n/dev/nvme0n1p2 / ext4 rw 0 0\n/dev/sda1 /mnt/My\\040Drive exfat rw 0 0\ntmpfs /run tmpfs rw 0 0\n"
	parsedMounts := parseLinuxMounts(mounts)
	if len(parsedMounts) != 2 || parsedMounts[1].MountPoint != "/mnt/My Drive" {
		t.Errorf("unexpected parsed mounts: %+v", parsedMounts)
	}
}

func TestScannerAccuracyAndConcurrency(t *testing.T) {
	tmp := evalTempDir(t)
	root := filepath.Join(tmp, "scan_root")
	a1 := writeSizedFile(t, filepath.Join(root, "dirA", "file1.bin"), 16384, 'A')
	a2 := writeSizedFile(t, filepath.Join(root, "dirA", "file2.bin"), 8192, 'B')

	if err := os.MkdirAll(filepath.Join(root, "dirB"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "dirA", "file1.bin"), filepath.Join(root, "dirB", "hardlink.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "dirA", "file1.bin"), filepath.Join(root, "dirB", "sym.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "dirB", "loop_dir")); err != nil {
		t.Fatal(err)
	}

	appBin := writeSizedFile(t, filepath.Join(root, "Apps", "Demo.app", "Contents", "MacOS", "Demo"), 12288, 'C')
	appRes := writeSizedFile(t, filepath.Join(root, "Apps", "Demo.app", "Contents", "Resources", "data.pak"), 8192, 'D')

	// Permission-denied dir (restored to 0o700 in t.Cleanup)
	lockedDir := filepath.Join(root, "locked_dir")
	writeSizedFile(t, filepath.Join(lockedDir, "secret.bin"), 4096, 'E')
	isRoot := os.Geteuid() == 0
	if !isRoot {
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(lockedDir, 0o700)
		})
	}

	target, err := resolveTarget(root, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) {
		c.MinDirBytes = 1
		c.Workers = 4
	})
	watched := buildWatchedSpecs(target, filepath.Join(tmp, "nohome"))
	scan := scanFilesystem(target, cfg, watched, filepath.Join(tmp, "nohome"), time.Now())

	expectedAlloc := a1 + a2 + appBin + appRes
	if scan.scannedAllocatedBytes != expectedAlloc || scan.rootNode.totalAllocated != expectedAlloc {
		t.Errorf("allocated mismatch: scanned=%d tree=%d expected=%d", scan.scannedAllocatedBytes, scan.rootNode.totalAllocated, expectedAlloc)
	}
	if scan.hardlinksDeduped != 1 {
		t.Errorf("expected 1 hardlink deduped, got %d", scan.hardlinksDeduped)
	}
	if scan.symlinksSkipped < 2 {
		t.Errorf("expected >= 2 symlinks skipped, got %d", scan.symlinksSkipped)
	}
	if !isRoot && scan.permissionDeniedCount != 1 {
		t.Errorf("expected 1 permission denied, got %d", scan.permissionDeniedCount)
	}

	rep := buildReport(target, cfg, scan, filepath.Join(tmp, "nohome"), 0.1, time.Now())
	var appsNode, demoNode *TreeNode
	for _, c := range rep.SpaceTree.Children {
		if c.Name == "Apps" {
			appsNode = c
			break
		}
	}
	if appsNode == nil {
		t.Fatalf("Apps node missing from SpaceTree")
	}
	for _, c := range appsNode.Children {
		if c.Name == "Demo.app" {
			demoNode = c
			break
		}
	}
	if demoNode == nil || !demoNode.IsPackage || len(demoNode.Children) != 0 || demoNode.SizeBytes != appBin+appRes {
		t.Errorf("unexpected Demo.app tree node: %+v", demoNode)
	}

	t.Run("SparseAndDataless", func(t *testing.T) {
		sroot := filepath.Join(tmp, "sparse_root")
		cloudFile := filepath.Join(sroot, "Library", "CloudStorage", "Drive", "evicted.mov")
		if err := os.MkdirAll(filepath.Dir(cloudFile), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cloudFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(cloudFile, 10_000_000); err != nil {
			t.Fatal(err)
		}

		sparseFile := filepath.Join(sroot, "VM", "disk.raw")
		if err := os.MkdirAll(filepath.Dir(sparseFile), 0o750); err != nil {
			t.Fatal(err)
		}
		sf, err := os.OpenFile(sparseFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sf.Seek(10_000_000, 0); err != nil {
			_ = sf.Close()
			t.Fatal(err)
		}
		if _, err := sf.Write(bytes.Repeat([]byte{'X'}, 16384)); err != nil {
			_ = sf.Close()
			t.Fatal(err)
		}
		if err := sf.Close(); err != nil {
			t.Fatal(err)
		}
		sfi, err := os.Lstat(sparseFile)
		if err != nil {
			t.Fatal(err)
		}
		sm, _ := statMeta(sfi)
		expectedSparse := isSparseAllocation(sm.logicalBytes, sm.allocatedBytes)

		starget, err := resolveTarget(sroot, false, "/Volumes", true)
		if err != nil {
			t.Fatal(err)
		}
		swatched := buildWatchedSpecs(starget, filepath.Join(tmp, "nohome"))
		sscan := scanFilesystem(starget, cfg, swatched, filepath.Join(tmp, "nohome"), time.Now())
		if sscan.datalessFilesCount != 1 || sscan.datalessLogicalBytes != 10_000_000 {
			t.Errorf("expected 1 dataless file (10MB), got count=%d bytes=%d", sscan.datalessFilesCount, sscan.datalessLogicalBytes)
		}
		var foundSparse *FileEntry
		for i := range sscan.largestFiles {
			if sscan.largestFiles[i].Path == sparseFile {
				foundSparse = &sscan.largestFiles[i]
				break
			}
		}
		if foundSparse == nil {
			t.Fatalf("sparse file not found in largestFiles")
		}
		if foundSparse.IsSparse != expectedSparse {
			t.Errorf("sparse mismatch: got=%v expected=%v", foundSparse.IsSparse, expectedSparse)
		}
		if runtime.GOOS == "linux" && !expectedSparse {
			t.Errorf("expected Linux ext4/tmpfs to allocate sparse hole")
		}
	})
}

func TestArtifactSafetyExclusions(t *testing.T) {
	tmp := evalTempDir(t)
	fakeHome := filepath.Join(tmp, "home")
	projRoot := filepath.Join(tmp, "projects")

	// Valid user project node_modules WITH package.json (with nested node_modules -> no double-count!)
	writeSizedFile(t, filepath.Join(projRoot, "web_stale", "package.json"), 1024, '{')
	nmOuter := writeSizedFile(t, filepath.Join(projRoot, "web_stale", "node_modules", "pkg", "index.js"), 16384, 'A')
	nmInner := writeSizedFile(t, filepath.Join(projRoot, "web_stale", "node_modules", "pkg", "node_modules", "sub", "a.js"), 8192, 'B')

	// Active project node_modules (0 days old -> must NOT count toward ReclaimableBytes!)
	writeSizedFile(t, filepath.Join(projRoot, "web_active", "package.json"), 1024, '{')
	writeSizedFile(t, filepath.Join(projRoot, "web_active", "node_modules", "pkg", "index.js"), 16384, 'C')

	// Backdate web_stale/node_modules by 60 days
	oldTime := time.Now().Add(-60 * 24 * time.Hour)
	for _, p := range []string{
		filepath.Join(projRoot, "web_stale", "node_modules", "pkg", "index.js"),
		filepath.Join(projRoot, "web_stale", "node_modules", "pkg", "node_modules", "sub", "a.js"),
		filepath.Join(projRoot, "web_stale", "node_modules"),
	} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	// INVALID / EXCLUDED cases that MUST NOT be flagged as project build artifacts:
	// 1. node_modules WITHOUT package.json
	writeSizedFile(t, filepath.Join(projRoot, "no_pkg_json", "node_modules", "file.js"), 16384, 'D')
	// 2. node_modules inside an .app bundle
	writeSizedFile(t, filepath.Join(projRoot, "Apps", "Slack.app", "Contents", "Resources", "package.json"), 1024, '{')
	writeSizedFile(t, filepath.Join(projRoot, "Apps", "Slack.app", "Contents", "Resources", "node_modules", "dep.js"), 16384, 'E')
	// 3. node_modules inside ~/Library/Application Support
	writeSizedFile(t, filepath.Join(fakeHome, "Library", "Application Support", "Code", "package.json"), 1024, '{')
	writeSizedFile(t, filepath.Join(fakeHome, "Library", "Application Support", "Code", "node_modules", "dep.js"), 16384, 'F')
	// 4. node_modules inside hidden tool dir ~/.nvm
	writeSizedFile(t, filepath.Join(fakeHome, ".nvm", "versions", "node", "v22", "package.json"), 1024, '{')
	writeSizedFile(t, filepath.Join(fakeHome, ".nvm", "versions", "node", "v22", "node_modules", "npm", "cli.js"), 16384, 'G')
	// 5. Generic target without Cargo.toml or pom.xml, vs Rust target WITH Cargo.toml
	writeSizedFile(t, filepath.Join(projRoot, "generic", "target", "output.bin"), 16384, 'H')
	writeSizedFile(t, filepath.Join(projRoot, "rustapp", "Cargo.toml"), 1024, '[')
	rustArt := writeSizedFile(t, filepath.Join(projRoot, "rustapp", "target", "debug", "app"), 16384, 'I')
	for _, p := range []string{
		filepath.Join(projRoot, "rustapp", "target", "debug", "app"),
		filepath.Join(projRoot, "rustapp", "target", "debug"),
		filepath.Join(projRoot, "rustapp", "target"),
	} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	// 6. Python .venv WITH pyvenv.cfg vs venv WITHOUT pyvenv.cfg
	writeSizedFile(t, filepath.Join(projRoot, "pyproj", ".venv", "pyvenv.cfg"), 1024, 'h')
	writeSizedFile(t, filepath.Join(projRoot, "pyproj", ".venv", "lib", "pkg.so"), 16384, 'J')
	writeSizedFile(t, filepath.Join(projRoot, "notpy", "venv", "data.bin"), 16384, 'K')

	target, err := resolveTarget(tmp, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) { c.StaleDays = 30 })
	watched := buildWatchedSpecs(target, fakeHome)
	scan := scanFilesystem(target, cfg, watched, fakeHome, time.Now())
	rep := buildReport(target, cfg, scan, fakeHome, 0.1, time.Now())

	nmStale, ok := findFinding(rep.Findings, "artifact_node_modules")
	if !ok {
		t.Fatalf("expected artifact_node_modules finding, got %+v", rep.Findings)
	}
	if nmStale.ReclaimScope != ScopeFull || nmStale.ReclaimableBytes == nil || *nmStale.ReclaimableBytes != nmOuter+nmInner {
		t.Errorf("expected stale node_modules reclaim=%d, got scope=%s bytes=%v", nmOuter+nmInner, nmStale.ReclaimScope, nmStale.ReclaimableBytes)
	}
	nmActive, ok := findFinding(rep.Findings, "artifact_node_modules_active")
	if !ok || nmActive.ReclaimScope != ScopeReview || nmActive.ReclaimableBytes != nil {
		t.Errorf("expected active node_modules to be ScopeReview with nil ReclaimableBytes, got %+v (ok=%v)", nmActive, ok)
	}

	rustF, ok := findFinding(rep.Findings, "artifact_rust-target")
	if !ok || rustF.ReclaimableBytes == nil || *rustF.ReclaimableBytes != rustArt {
		t.Errorf("expected rust-target reclaim=%d, got %+v (ok=%v)", rustArt, rustF, ok)
	}

	// python-venv should be ScopeReview with nil ReclaimableBytes
	if pyF, ok := findFinding(rep.Findings, "artifact_python-venv_active"); !ok || pyF.ReclaimScope != ScopeReview || pyF.ReclaimableBytes != nil {
		t.Errorf("expected python-venv as ScopeReview with nil ReclaimableBytes, got %+v (ok=%v)", pyF, ok)
	}

	// Verify Slack.app, Application Support, ~/.nvm, no_pkg_json, generic/target, notpy/venv are NOT in any artifact paths
	for _, f := range rep.Findings {
		if f.Category != "build_artifacts" {
			continue
		}
		for _, fp := range f.Paths {
			for _, forbidden := range []string{"Slack.app", "Application Support", ".nvm", "no_pkg_json", "generic", "notpy"} {
				if strings.Contains(fp.Path, forbidden) {
					t.Errorf("forbidden path %q appeared in build_artifacts finding %s", fp.Path, f.ID)
				}
			}
		}
	}
}

func TestReclaimableHonestyAndDeduplication(t *testing.T) {
	tmp := evalTempDir(t)
	home := filepath.Join(tmp, "home")

	hbBytes := writeSizedFile(t, filepath.Join(home, "Library", "Caches", "Homebrew", "foo.tar.gz"), 32768, 'H')
	pipBytes := writeSizedFile(t, filepath.Join(home, "Library", "Caches", "pip", "bar.whl"), 24576, 'P')
	otherBytes := writeSizedFile(t, filepath.Join(home, "Library", "Caches", "OtherApp", "cache.dat"), 40960, 'O')

	// Partial / Review targets that MUST NEVER report ScopeFull or inflate VerifiedReclaimableBytes
	writeSizedFile(t, filepath.Join(home, "Library", "Developer", "CoreSimulator", "Devices", "dev1.dmg"), 32768, 'S')
	writeSizedFile(t, filepath.Join(home, "Library", "pnpm", "store", "v3", "pkg.tgz"), 32768, 'N')
	writeSizedFile(t, filepath.Join(home, ".ollama", "models", "blobs", "sha256-abc"), 32768, 'L')

	// Duplicate .dmg files inside ~/Downloads (must NOT double-count Downloads + Installers + Duplicates)
	dmgPayload := bytes.Repeat([]byte("DMG_PAYLOAD_"), 20000) // ~240 KB
	dmg1 := filepath.Join(home, "Downloads", "App1.dmg")
	dmg2 := filepath.Join(home, "Downloads", "App1-copy.dmg")
	if err := os.MkdirAll(filepath.Dir(dmg1), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmg1, dmgPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmg2, dmgPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	fi1, _ := os.Lstat(dmg1)
	m1, _ := statMeta(fi1)

	target, err := resolveTarget(home, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) {
		c.NoDupes = false
		c.DupeMinBytes = 200_000
	})
	watched := buildWatchedSpecs(target, home)
	scan := scanFilesystem(target, cfg, watched, home, time.Now())
	rep := buildReport(target, cfg, scan, home, 0.1, time.Now())

	// Umbrella ~/Library/Caches must be ScopeReview, ReclaimableBytes == nil, and net of Homebrew+pip
	uc, ok := findFinding(rep.Findings, "user_library_caches")
	if !ok {
		t.Fatalf("missing user_library_caches")
	}
	if uc.ReclaimScope != ScopeReview || uc.ReclaimableBytes != nil || uc.ObservedBytes != otherBytes {
		t.Errorf("user_library_caches unexpected: scope=%s reclaim=%v observed=%d wantObserved=%d", uc.ReclaimScope, uc.ReclaimableBytes, uc.ObservedBytes, otherBytes)
	}

	for _, id := range []string{"coresimulator_devices", "pnpm_store_0", "ollama_models", "downloads_dir", "large_installers"} {
		f, ok := findFinding(rep.Findings, id)
		if !ok {
			t.Fatalf("missing finding %s", id)
		}
		if f.ReclaimScope == ScopeFull || f.ReclaimableBytes != nil {
			t.Errorf("finding %s must not claim ScopeFull/ReclaimableBytes: %+v", id, f)
		}
	}

	expectedVerified := hbBytes + pipBytes + m1.allocatedBytes
	if rep.AIAnalysisHints.VerifiedReclaimableBytes != expectedVerified {
		t.Errorf("VerifiedReclaimableBytes = %d, want %d", rep.AIAnalysisHints.VerifiedReclaimableBytes, expectedVerified)
	}
}

func TestExternalVolumeScoping(t *testing.T) {
	tmp := evalTempDir(t)
	home := filepath.Join(tmp, "home")
	volsDir := filepath.Join(tmp, "Volumes")
	extDir := filepath.Join(volsDir, "Parker's Drive")

	writeSizedFile(t, filepath.Join(extDir, ".Trashes", "501", "old.zip"), 16384, 'T')
	writeSizedFile(t, filepath.Join(extDir, ".Spotlight-V100", "store.db"), 12288, 'S')
	writeSizedFile(t, filepath.Join(extDir, "Backups.backupdb", "mac", "2026-01-01", "file"), 16384, 'B')
	writeSizedFile(t, filepath.Join(extDir, "App.dmg"), 32768, 'D')

	target, err := resolveTarget("parker's drive", false, volsDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if target.Kind != "external" {
		t.Fatalf("expected external kind, got %s", target.Kind)
	}
	watched := buildWatchedSpecs(target, home)
	for _, sp := range watched {
		if strings.Contains(sp.id, "homebrew") || strings.Contains(sp.id, "docker") {
			t.Errorf("unexpected boot/home spec %s registered for external volume", sp.id)
		}
	}

	scan := scanFilesystem(target, testConfig(nil), watched, home, time.Now())
	rep := buildReport(target, testConfig(nil), scan, home, 0.1, time.Now())

	if len(rep.Volume.Docker) != 0 {
		t.Errorf("expected no docker info on external volume scan")
	}
	for _, id := range []string{"volume_trashes", "volume_spotlight", "timemachine_backupdb", "large_installers"} {
		f, ok := findFinding(rep.Findings, id)
		if !ok {
			t.Errorf("expected finding %s on external volume", id)
			continue
		}
		if f.ReclaimScope == ScopeFull || f.ReclaimableBytes != nil {
			t.Errorf("external finding %s should not be ScopeFull: %+v", id, f)
		}
		if strings.Contains(f.CleanupCommand, "tmutil thinlocalsnapshots /") {
			t.Errorf("external volume must never suggest thinning / snapshots")
		}
		if f.InspectCommand != "" && !strings.Contains(strings.ToLower(f.InspectCommand), `parker'\''s drive`) {
			t.Errorf("expected shellQuote escaping in InspectCommand: %s", f.InspectCommand)
		}
		if f.CleanupCommand != "" && !strings.Contains(strings.ToLower(f.CleanupCommand), `parker'\''s drive`) {
			t.Errorf("expected shellQuote escaping in CleanupCommand: %s", f.CleanupCommand)
		}
	}
}

func TestDuplicateVerification(t *testing.T) {
	tmp := evalTempDir(t)
	root := filepath.Join(tmp, "dupes")

	size := 300_000
	head := bytes.Repeat([]byte{'H'}, 70_000)
	tail := bytes.Repeat([]byte{'T'}, 70_000)
	midA := bytes.Repeat([]byte{'M'}, size-len(head)-len(tail))
	midB := bytes.Repeat([]byte{'N'}, size-len(head)-len(tail))

	payloadA := append(append([]byte{}, head...), midA...)
	payloadA = append(payloadA, tail...)
	payloadB := append(append([]byte{}, head...), midB...)
	payloadB = append(payloadB, tail...)

	files := []struct {
		rel  string
		data []byte
	}{
		{"docs/copy1.bin", payloadA},
		{"docs/copy2.bin", payloadA},
		{"docs/diff_middle.bin", payloadB},
		{".Trash/trashed.bin", payloadA},
		{"Library/CloudStorage/OneDrive/cloud.bin", payloadA},
	}
	for _, f := range files {
		p := filepath.Join(root, f.rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	target, err := resolveTarget(root, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) {
		c.NoDupes = false
		c.DupeMinBytes = 200_000
		c.MinFileBytes = 200_000
	})
	watched := buildWatchedSpecs(target, root)
	scan := scanFilesystem(target, cfg, watched, root, time.Now())
	rep := buildReport(target, cfg, scan, root, 0.1, time.Now())

	if len(rep.DuplicateGroups) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d (%+v)", len(rep.DuplicateGroups), rep.DuplicateGroups)
	}
	g := rep.DuplicateGroups[0]
	if g.Count != 2 || g.Paths[0] != filepath.Join(root, "docs", "copy1.bin") || g.Paths[1] != filepath.Join(root, "docs", "copy2.bin") {
		t.Errorf("unexpected duplicate group: %+v", g)
	}

	// --no-dupes disables duplicate verification
	cfgNoDupe := testConfig(func(c *ScanConfig) {
		c.NoDupes = true
		c.DupeMinBytes = 200_000
	})
	scan2 := scanFilesystem(target, cfgNoDupe, watched, root, time.Now())
	rep2 := buildReport(target, cfgNoDupe, scan2, root, 0.1, time.Now())
	if len(rep2.DuplicateGroups) != 0 {
		t.Errorf("expected 0 duplicate groups when NoDupes=true")
	}
}

func TestUnclassifiedHotspots(t *testing.T) {
	tmp := evalTempDir(t)
	home := filepath.Join(tmp, "hotspot home")
	writeSizedFile(t, filepath.Join(home, "Movies", "RawFootage", "take1.mp4"), 65536, 'V')

	target, err := resolveTarget(home, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(nil)
	watched := buildWatchedSpecs(target, home)
	scan := scanFilesystem(target, cfg, watched, home, time.Now())
	rep := buildReport(target, cfg, scan, home, 0.1, time.Now())

	foundMovies := false
	for _, hs := range rep.AIAnalysisHints.UnclassifiedHotspots {
		if strings.HasPrefix(hs.Path, filepath.Join(home, "Movies")) {
			foundMovies = true
			break
		}
	}
	if !foundMovies {
		t.Errorf("expected Movies hotspot in %+v", rep.AIAnalysisHints.UnclassifiedHotspots)
	}
	if len(rep.AIAnalysisHints.RecommendedFollowUps) == 0 || !strings.Contains(rep.AIAnalysisHints.RecommendedFollowUps[0], `'`) {
		t.Errorf("expected shell-quoted follow-up command for path with space, got %v", rep.AIAnalysisHints.RecommendedFollowUps)
	}
}

func TestCLIAndWrapperEndToEnd(t *testing.T) {
	tmp := evalTempDir(t)
	fixture := filepath.Join(tmp, "cli_fixture")
	writeSizedFile(t, filepath.Join(fixture, "Movies", "clip.mp4"), 65536, 'M')
	writeSizedFile(t, filepath.Join(fixture, "Installer.dmg"), 32768, 'I')

	// Build standalone binary and also test bin/disk-space launcher wrapper
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(repoRoot, "bin", "disk-space")
	cacheDir := filepath.Join(tmp, "xdg_cache")

	runWrapper := func(args ...string) (string, string, int) {
		cmd := exec.Command(wrapper, args...)
		cmd.Env = append(os.Environ(), "XDG_CACHE_HOME="+cacheDir)
		var outB, errB bytes.Buffer
		cmd.Stdout = &outB
		cmd.Stderr = &errB
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		return outB.String(), errB.String(), code
	}

	outHelp, errHelp, codeHelp := runWrapper("--help")
	if codeHelp != 0 || !strings.Contains(errHelp+outHelp, "disk-space") {
		t.Fatalf("--help failed (%d): %s %s", codeHelp, outHelp, errHelp)
	}

	outList, errList, codeList := runWrapper("--list", "--no-system-checks", "--format", "json")
	if codeList != 0 {
		t.Fatalf("--list failed (%d): %s", codeList, errList)
	}
	var listParsed map[string][]VolumeListing
	if err := json.Unmarshal([]byte(outList), &listParsed); err != nil || len(listParsed["volumes"]) == 0 {
		t.Fatalf("unexpected --list json: err=%v out=%s", err, outList)
	}

	// Test target BEFORE flags (flags after positional arg)
	outText, errText, codeText := runWrapper(fixture, "--no-system-checks", "--no-color", "--min-dir-mb", "0.01", "--min-file-mb", "0.01")
	if codeText != 0 || !strings.Contains(outText, "Storage Overview") || !strings.Contains(outText, "Cleanup & Storage Findings") {
		t.Fatalf("text CLI failed (%d): %s\n%s", codeText, errText, outText)
	}

	// Test flags BEFORE target and -o auto-format inference (.json and .md)
	outJSONPath := filepath.Join(tmp, "report.json")
	_, errJSON, codeJSON := runWrapper("--no-system-checks", "--min-dir-mb", "0.01", "--min-file-mb", "0.01", "-o", outJSONPath, fixture)
	if codeJSON != 0 {
		t.Fatalf("-o json failed (%d): %s", codeJSON, errJSON)
	}
	rawJSON, err := os.ReadFile(outJSONPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(rawJSON, &rep); err != nil || rep.SchemaVersion != SchemaVersion {
		t.Fatalf("invalid report JSON: err=%v schema=%s", err, rep.SchemaVersion)
	}

	outMDPath := filepath.Join(tmp, "report.md")
	_, errMD, codeMD := runWrapper(fixture, "--no-system-checks", "--min-dir-mb", "0.01", "--min-file-mb", "0.01", "-o", outMDPath)
	if codeMD != 0 {
		t.Fatalf("-o md failed (%d): %s", codeMD, errMD)
	}
	rawMD, err := os.ReadFile(outMDPath)
	if err != nil {
		t.Fatal(err)
	}
	md := string(rawMD)
	if !strings.Contains(md, "# Disk Space Analysis Report:") || !strings.Contains(md, "## Cleanup & Storage Findings") || !strings.Contains(md, "## Agent Analysis Guide") {
		t.Errorf("AI markdown missing expected sections:\n%s", md)
	}

	// Live macOS system integration check
	if runtime.GOOS == "darwin" {
		macList, macListErr, macCode := runWrapper("--list", "--format", "json")
		if macCode != 0 {
			t.Fatalf("macOS live --list failed (%d): %s", macCode, macListErr)
		}
		var ml map[string][]VolumeListing
		if err := json.Unmarshal([]byte(macList), &ml); err != nil || len(ml["volumes"]) == 0 {
			t.Fatalf("macOS live --list invalid JSON: %v", err)
		}
		hasBoot := false
		for _, v := range ml["volumes"] {
			if v.Kind == "boot" && v.Filesystem != "" {
				hasBoot = true
			}
		}
		if !hasBoot {
			t.Errorf("expected macOS boot volume with filesystem, got %+v", ml["volumes"])
		}

		macScan, macScanErr, macScanCode := runWrapper(fixture, "--format", "json", "--min-dir-mb", "0.01", "--min-file-mb", "0.01")
		if macScanCode != 0 {
			t.Fatalf("macOS live scan failed (%d): %s", macScanCode, macScanErr)
		}
		var macRep Report
		if err := json.Unmarshal([]byte(macScan), &macRep); err != nil {
			t.Fatal(err)
		}
		if macRep.Volume.MacOSVersion == "" || macRep.Volume.Filesystem == "unknown" {
			t.Errorf("expected macOS version and filesystem, got version=%q fs=%q", macRep.Volume.MacOSVersion, macRep.Volume.Filesystem)
		}
	}
}
