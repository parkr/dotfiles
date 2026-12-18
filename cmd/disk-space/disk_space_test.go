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

func backdateTree(t *testing.T, root string, ts time.Time) {
	t.Helper()
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		return os.Chtimes(p, ts, ts)
	})
	if err != nil {
		t.Fatalf("backdateTree walk %s: %v", root, err)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chtimes(dirs[i], ts, ts); err != nil {
			t.Fatalf("backdateTree dir %s: %v", dirs[i], err)
		}
	}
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

	// Backdate web_stale/node_modules tree by 60 days (including all descendant directories)
	oldTime := time.Now().Add(-60 * 24 * time.Hour)
	backdateTree(t, filepath.Join(projRoot, "web_stale", "node_modules"), oldTime)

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
	backdateTree(t, filepath.Join(projRoot, "rustapp", "target"), oldTime)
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

	expectedVerified := hbBytes + pipBytes
	dupeF, hasDupe := findFinding(rep.Findings, "duplicate_large_files")
	if !hasDupe {
		t.Fatalf("expected duplicate_large_files finding")
	}
	if isNonCopyOnWriteFS(rep.Volume.Filesystem) {
		if dupeF.ReclaimScope != ScopeFull || dupeF.ReclaimableBytes == nil || *dupeF.ReclaimableBytes != m1.allocatedBytes {
			t.Errorf("non-CoW duplicate finding unexpected: %+v", dupeF)
		}
		expectedVerified += m1.allocatedBytes
	} else {
		if dupeF.ReclaimScope != ScopeReview || dupeF.ReclaimableBytes != nil {
			t.Errorf("CoW/unverified duplicate finding must be ScopeReview with nil ReclaimableBytes: %+v", dupeF)
		}
	}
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

func TestDuplicateUncoveredOverlapAndCoW(t *testing.T) {
	t.Run("isNonCopyOnWriteFS", func(t *testing.T) {
		cases := []struct {
			fs   string
			want bool
		}{
			{"ext4", true},
			{"EXT3", true},
			{"tmpfs", true},
			{"hfs+", true},
			{"hfsplus", true},
			{"exfat", true},
			{"ntfs3", true},
			{"apfs", false},
			{"APFS", false},
			{"btrfs", false},
			{"xfs", false},
			{"zfs", false},
			{"bcachefs", false},
			{"fuse", false},
			{"nfs", false},
			{"smb3", false},
			{"unknown", false},
			{"", false},
		}
		for _, tc := range cases {
			if got := isNonCopyOnWriteFS(tc.fs); got != tc.want {
				t.Errorf("isNonCopyOnWriteFS(%q) = %v, want %v", tc.fs, got, tc.want)
			}
		}
	})

	tmp := evalTempDir(t)
	home := filepath.Join(tmp, "home")
	oldTime := time.Now().Add(-60 * 24 * time.Hour)

	// Group A: 3 identical files (1 inside stale node_modules, 2 outside)
	payloadA := bytes.Repeat([]byte("DUP_A_"), 40000) // 240 KB
	writeSizedFile(t, filepath.Join(home, "projA", "package.json"), 128, '{')
	aNMPath := filepath.Join(home, "projA", "node_modules", "a.bin")
	aOut1 := filepath.Join(home, "docs", "a1.bin")
	aOut2 := filepath.Join(home, "docs", "a2.bin")
	for _, p := range []string{aNMPath, aOut1, aOut2} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, payloadA, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fiA, err := os.Lstat(aNMPath)
	if err != nil {
		t.Fatal(err)
	}
	mA, _ := statMeta(fiA)
	backdateTree(t, filepath.Join(home, "projA", "node_modules"), oldTime)

	// Group B: 2 identical files (1 inside stale node_modules, 1 outside) -> 0 uncovered excess
	payloadB := bytes.Repeat([]byte("DUP_B_"), 40000) // 240 KB
	bNMPath := filepath.Join(home, "projA", "node_modules", "b.bin")
	bOut := filepath.Join(home, "docs", "b1.bin")
	for _, p := range []string{bNMPath, bOut} {
		if err := os.WriteFile(p, payloadB, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fiB, err := os.Lstat(bNMPath)
	if err != nil {
		t.Fatal(err)
	}
	mB, _ := statMeta(fiB)
	backdateTree(t, filepath.Join(home, "projA", "node_modules"), oldTime)

	target, err := resolveTarget(home, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) {
		c.NoDupes = false
		c.DupeMinBytes = 200_000
		c.MinFileBytes = 4096
		c.StaleDays = 30
	})
	watched := buildWatchedSpecs(target, home)
	scan := scanFilesystem(target, cfg, watched, home, time.Now())

	// Non-CoW: only 1 uncovered copy of Group A should count; Group B adds 0.
	nonCoWGroups := findDuplicateGroups(scan.dupeCandidates, 20, true)
	findingsNonCoW, _, _, verifiedNonCoW := buildFindings(target, cfg, scan, nil, nil, nonCoWGroups, true, time.Now())
	df, ok := findFinding(findingsNonCoW, "duplicate_large_files")
	if !ok {
		t.Fatalf("expected duplicate_large_files finding on non-CoW")
	}
	if df.ReclaimScope != ScopeFull || df.ReclaimableBytes == nil || *df.ReclaimableBytes != mA.allocatedBytes || df.ObservedBytes != mA.allocatedBytes || df.ItemCount != 1 {
		t.Errorf("unexpected non-CoW duplicate finding: %+v (want %d)", df, mA.allocatedBytes)
	}
	wantTotal := mA.allocatedBytes + mB.allocatedBytes + mA.allocatedBytes
	if verifiedNonCoW != wantTotal {
		t.Errorf("verifiedNonCoW = %d, want %d (staleNM + 1 uncovered copy)", verifiedNonCoW, wantTotal)
	}

	// Group with only 1 covered + 1 uncovered produces no duplicate_large_files finding.
	onlyB := []DuplicateGroup{
		{
			SHA256:                "deadbeef",
			FileSizeBytes:         int64(len(payloadB)),
			FileSizeHuman:         formatBytes(int64(len(payloadB))),
			EstimatedSavingsBytes: mB.allocatedBytes,
			EstimatedSavingsHuman: formatBytes(mB.allocatedBytes),
			Count:                 2,
			Paths:                 []string{bNMPath, bOut},
			pathAllocs:            []int64{mB.allocatedBytes, mB.allocatedBytes},
		},
	}
	findingsOnlyB, _, _, _ := buildFindings(target, cfg, scan, nil, nil, onlyB, true, time.Now())
	if _, ok := findFinding(findingsOnlyB, "duplicate_large_files"); ok {
		t.Errorf("expected no duplicate_large_files finding when only 1 copy is uncovered")
	}

	// Unequal uncovered allocations: sum(U) - max(U) = (300k + 100k) - 300k = 100k.
	unequal := []DuplicateGroup{
		{
			SHA256:                "cafebabe",
			FileSizeBytes:         300_000,
			FileSizeHuman:         formatBytes(300_000),
			EstimatedSavingsBytes: 300_000,
			EstimatedSavingsHuman: formatBytes(300_000),
			Count:                 3,
			Paths:                 []string{aNMPath, aOut1, aOut2},
			pathAllocs:            []int64{200_000, 300_000, 100_000},
		},
	}
	findingsUneq, _, _, _ := buildFindings(target, cfg, scan, nil, nil, unequal, true, time.Now())
	du, ok := findFinding(findingsUneq, "duplicate_large_files")
	if !ok || du.ReclaimableBytes == nil || *du.ReclaimableBytes != 100_000 {
		t.Errorf("expected unequal uncovered savings 100000, got %+v (ok=%v)", du, ok)
	}

	// CoW / unverified filesystem: estimated only, never verified reclaimable.
	cowGroups := findDuplicateGroups(scan.dupeCandidates, 20, false)
	if len(cowGroups) == 0 || !cowGroups[0].SavingsEstimated || cowGroups[0].ReclaimableBytes != nil || cowGroups[0].EstimatedSavingsBytes <= 0 {
		t.Fatalf("unexpected CoW duplicate groups: %+v", cowGroups)
	}
	findingsCoW, _, _, verifiedCoW := buildFindings(target, cfg, scan, nil, nil, cowGroups, false, time.Now())
	dfc, ok := findFinding(findingsCoW, "duplicate_large_files")
	if !ok || dfc.ReclaimScope != ScopeReview || dfc.ReclaimableBytes != nil || dfc.ObservedBytes != mA.allocatedBytes {
		t.Errorf("unexpected CoW duplicate finding: %+v (ok=%v)", dfc, ok)
	}
	if verifiedCoW != mA.allocatedBytes+mB.allocatedBytes {
		t.Errorf("verifiedCoW = %d, want %d (staleNM only)", verifiedCoW, mA.allocatedBytes+mB.allocatedBytes)
	}

	rep := buildReport(target, cfg, scan, home, 0.1, time.Now())
	rep.DuplicateGroups = cowGroups
	textOut := formatText(rep, false)
	aiOut := formatAI(rep)
	if !strings.Contains(textOut, "Estimated — CoW/Unverified FS") || !strings.Contains(textOut, "up to ") {
		t.Errorf("text report missing estimated CoW wording:\n%s", textOut)
	}
	if !strings.Contains(aiOut, "Estimated — CoW/Unverified Filesystem") || !strings.Contains(aiOut, "up to ") {
		t.Errorf("AI report missing estimated CoW wording:\n%s", aiOut)
	}
}

func TestHardlinkReclaimableAccounting(t *testing.T) {
	t.Run("FullyExternallyHardlinkedCache", func(t *testing.T) {
		tmp := evalTempDir(t)
		home := filepath.Join(tmp, "home")
		uvFile := filepath.Join(home, ".cache", "uv", "archive-v0", "wheel.so")
		venvFile := filepath.Join(home, "proj", ".venv", "lib", "wheel.so")
		alloc := writeSizedFile(t, uvFile, 32768, 'U')
		if err := os.MkdirAll(filepath.Dir(venvFile), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(uvFile, venvFile); err != nil {
			t.Fatal(err)
		}

		target, err := resolveTarget(home, false, "/Volumes", true)
		if err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(func(c *ScanConfig) { c.MinFileBytes = 4096 })
		watched := buildWatchedSpecs(target, home)
		scan := scanFilesystem(target, cfg, watched, home, time.Now())
		rep := buildReport(target, cfg, scan, home, 0.1, time.Now())

		f, ok := findFinding(rep.Findings, "uv_dot_cache")
		if !ok {
			t.Fatalf("expected uv_dot_cache finding, got %+v", rep.Findings)
		}
		if f.ReclaimScope != ScopeReview || f.ReclaimableBytes != nil || f.ObservedBytes != alloc {
			t.Errorf("expected uv_dot_cache ScopeReview with nil ReclaimableBytes and observed=%d, got %+v", alloc, f)
		}
		if rep.AIAnalysisHints.VerifiedReclaimableBytes != 0 {
			t.Errorf("expected VerifiedReclaimableBytes=0, got %d", rep.AIAnalysisHints.VerifiedReclaimableBytes)
		}
	})

	t.Run("MixedCacheAndSiblingDedup", func(t *testing.T) {
		tmp := evalTempDir(t)
		home := filepath.Join(tmp, "home")
		// 1. unshared file in uv cache
		unshared := writeSizedFile(t, filepath.Join(home, ".cache", "uv", "solo.bin"), 16384, 'S')
		// 2. internal-only 2-link pair inside uv cache
		in1 := filepath.Join(home, ".cache", "uv", "in1.bin")
		in2 := filepath.Join(home, ".cache", "uv", "in2.bin")
		internalPair := writeSizedFile(t, in1, 16384, 'I')
		if err := os.Link(in1, in2); err != nil {
			t.Fatal(err)
		}
		// 3. shared hardlink between sibling caches uv and pip under ~/.cache
		sharedUV := filepath.Join(home, ".cache", "uv", "shared.whl")
		sharedPip := filepath.Join(home, ".cache", "pip", "shared.whl")
		shared := writeSizedFile(t, sharedUV, 24576, 'X')
		if err := os.MkdirAll(filepath.Dir(sharedPip), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(sharedUV, sharedPip); err != nil {
			t.Fatal(err)
		}
		// 4. other cache entry under ~/.cache
		other := writeSizedFile(t, filepath.Join(home, ".cache", "misc", "data.bin"), 20480, 'M')

		target, err := resolveTarget(home, false, "/Volumes", true)
		if err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(func(c *ScanConfig) { c.MinFileBytes = 4096 })
		watched := buildWatchedSpecs(target, home)
		scan := scanFilesystem(target, cfg, watched, home, time.Now())
		rep := buildReport(target, cfg, scan, home, 0.1, time.Now())

		uvF, ok := findFinding(rep.Findings, "uv_dot_cache")
		if !ok {
			t.Fatalf("missing uv_dot_cache")
		}
		wantUVObs := unshared + internalPair + shared
		wantUVRec := unshared + internalPair
		if uvF.ReclaimScope != ScopePartial || uvF.ObservedBytes != wantUVObs || uvF.ReclaimableBytes == nil || *uvF.ReclaimableBytes != wantUVRec {
			t.Errorf("uv_dot_cache unexpected: %+v (want obs=%d rec=%d)", uvF, wantUVObs, wantUVRec)
		}
		pipF, ok := findFinding(rep.Findings, "pip_dot_cache")
		if !ok {
			t.Fatalf("missing pip_dot_cache")
		}
		if pipF.ReclaimScope != ScopeReview || pipF.ReclaimableBytes != nil || pipF.ObservedBytes != shared {
			t.Errorf("pip_dot_cache unexpected: %+v (want obs=%d)", pipF, shared)
		}
		dotCache, ok := findFinding(rep.Findings, "user_dot_cache")
		if !ok {
			t.Fatalf("missing user_dot_cache")
		}
		if dotCache.ObservedBytes != other {
			t.Errorf("user_dot_cache net ObservedBytes = %d, want %d (sibling shared inode must be deducted once)", dotCache.ObservedBytes, other)
		}
	})

	t.Run("StaleNodeModulesHardlinkedOutside", func(t *testing.T) {
		tmp := evalTempDir(t)
		home := filepath.Join(tmp, "home")
		oldTime := time.Now().Add(-60 * 24 * time.Hour)
		writeSizedFile(t, filepath.Join(home, "proj", "package.json"), 128, '{')
		nmFile := filepath.Join(home, "proj", "node_modules", "pkg", "index.js")
		storeFile := filepath.Join(home, "store", "index.js")
		alloc := writeSizedFile(t, nmFile, 32768, 'N')
		if err := os.MkdirAll(filepath.Dir(storeFile), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(nmFile, storeFile); err != nil {
			t.Fatal(err)
		}
		backdateTree(t, filepath.Join(home, "proj", "node_modules"), oldTime)

		target, err := resolveTarget(home, false, "/Volumes", true)
		if err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(func(c *ScanConfig) {
			c.MinFileBytes = 4096
			c.StaleDays = 30
		})
		watched := buildWatchedSpecs(target, home)
		scan := scanFilesystem(target, cfg, watched, home, time.Now())
		rep := buildReport(target, cfg, scan, home, 0.1, time.Now())

		nmF, ok := findFinding(rep.Findings, "artifact_node_modules")
		if !ok {
			t.Fatalf("expected artifact_node_modules finding")
		}
		if nmF.ReclaimScope != ScopeReview || nmF.ReclaimableBytes != nil || nmF.ObservedBytes != alloc {
			t.Errorf("hardlinked stale node_modules must be ScopeReview with nil ReclaimableBytes: %+v", nmF)
		}
		if rep.AIAnalysisHints.VerifiedReclaimableBytes != 0 {
			t.Errorf("expected VerifiedReclaimableBytes=0, got %d", rep.AIAnalysisHints.VerifiedReclaimableBytes)
		}
	})
}

func TestFlagReorderingAndStaleDaysExplicit(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{
			in:   []string{"-top", "10", "-depth", "2", "/tmp"},
			want: []string{"-top", "10", "-depth", "2", "/tmp"},
		},
		{
			in:   []string{"/tmp", "-top", "10", "-depth", "2"},
			want: []string{"-top", "10", "-depth", "2", "/tmp"},
		},
		{
			in:   []string{"--", "-l"},
			want: []string{"--", "-l"},
		},
		{
			in:   []string{"-format", "json", "--", "-l"},
			want: []string{"-format", "json", "--", "-l"},
		},
		{
			in:   []string{"-l", "--", "-foo"},
			want: []string{"-l", "--", "-foo"},
		},
	}
	for _, tc := range cases {
		got := reorderFlags(tc.in)
		if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("reorderFlags(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	tmp := evalTempDir(t)
	dashDir := filepath.Join(tmp, "-l")
	writeSizedFile(t, filepath.Join(dashDir, "data.bin"), 65536, 'L')
	tenDaysAgo := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dashDir, "data.bin"), tenDaysAgo, tenDaysAgo); err != nil {
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(repoRoot, "bin", "disk-space")
	cacheDir := filepath.Join(tmp, "xdg_cache")

	runCmd := func(dir string, args ...string) (string, string, int) {
		cmd := exec.Command(wrapper, args...)
		cmd.Dir = dir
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

	// Scan directory literally named "-l" using `-- -l`
	outDash, errDash, codeDash := runCmd(tmp, "-format", "json", "-no-system-checks", "-no-dupes", "--", "-l")
	if codeDash != 0 {
		t.Fatalf("-- -l scan failed (%d): %s %s", codeDash, errDash, outDash)
	}
	var dashRep Report
	if err := json.Unmarshal([]byte(outDash), &dashRep); err != nil {
		t.Fatalf("invalid json from -- -l: %v\n%s", err, outDash)
	}
	if dashRep.Volume.ScanPath != dashDir {
		t.Errorf("expected scan_path %q, got %q", dashDir, dashRep.Volume.ScanPath)
	}

	// Verify single-dash `-stale-days=5` bypasses the 180-day default floor
	outStale, errStale, codeStale := runCmd(tmp, "-format", "json", "-no-system-checks", "-no-dupes", "-min-file-mb", "0.01", "-stale-days=5", "--", "-l")
	if codeStale != 0 {
		t.Fatalf("-stale-days=5 failed (%d): %s %s", codeStale, errStale, outStale)
	}
	var staleRep Report
	if err := json.Unmarshal([]byte(outStale), &staleRep); err != nil {
		t.Fatal(err)
	}
	if _, ok := findFinding(staleRep.Findings, "stale_large_files"); !ok {
		t.Errorf("expected stale_large_files with -stale-days=5 on 10-day-old file, got %+v", staleRep.Findings)
	}

	// Omitting stale-days applies the 180-day default floor so the 10-day-old file is not stale
	outDefault, errDefault, codeDefault := runCmd(tmp, "-format", "json", "-no-system-checks", "-no-dupes", "-min-file-mb", "0.01", "--", "-l")
	if codeDefault != 0 {
		t.Fatalf("default stale check failed (%d): %s", codeDefault, errDefault)
	}
	var defRep Report
	if err := json.Unmarshal([]byte(outDefault), &defRep); err != nil {
		t.Fatal(err)
	}
	if _, ok := findFinding(defRep.Findings, "stale_large_files"); ok {
		t.Errorf("did not expect stale_large_files without explicit stale-days for 10-day-old file")
	}
}

func TestAPFSExactMatchDefersRoleFallback(t *testing.T) {
	twoContainers := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Containers</key>
  <array>
    <dict>
      <key>ContainerReference</key><string>disk1</string>
      <key>CapacityCeiling</key><integer>500000000000</integer>
      <key>CapacityFree</key><integer>100000000000</integer>
      <key>Volumes</key>
      <array>
        <dict>
          <key>DeviceIdentifier</key><string>disk1s1</string>
          <key>Name</key><string>OtherOS</string>
          <key>Roles</key><array><string>System</string></array>
          <key>CapacityInUse</key><integer>10000000000</integer>
        </dict>
        <dict>
          <key>DeviceIdentifier</key><string>disk1s5</string>
          <key>Name</key><string>OtherData</string>
          <key>Roles</key><array><string>Data</string></array>
          <key>CapacityInUse</key><integer>200000000000</integer>
        </dict>
      </array>
    </dict>
    <dict>
      <key>ContainerReference</key><string>disk3</string>
      <key>CapacityCeiling</key><integer>1000000000000</integer>
      <key>CapacityFree</key><integer>300000000000</integer>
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
          <key>CapacityInUse</key><integer>600000000000</integer>
        </dict>
        <dict>
          <key>DeviceIdentifier</key><string>disk3s6</string>
          <key>Name</key><string>VM</string>
          <key>Roles</key><array><string>VM</string></array>
          <key>CapacityInUse</key><integer>5000000000</integer>
        </dict>
      </array>
    </dict>
  </array>
</dict>
</plist>`)

	exact, err := parseAPFSList(twoContainers, "disk3s5", true)
	if err != nil || exact == nil {
		t.Fatalf("parseAPFSList exact failed: err=%v info=%v", err, exact)
	}
	if exact.ContainerRef != "disk3" || exact.SiblingVolumesBytes != 5_000_000_000 {
		t.Errorf("expected container disk3, got %+v", exact)
	}

	fallback, err := parseAPFSList(twoContainers, "", true)
	if err != nil || fallback == nil {
		t.Fatalf("parseAPFSList fallback failed: err=%v info=%v", err, fallback)
	}
	if fallback.ContainerRef != "disk1" {
		t.Errorf("expected role fallback to disk1 when device ID is empty, got %+v", fallback)
	}
}

func TestFindEnclosingVolumeLongestMatch(t *testing.T) {
	vols := []VolumeListing{
		{Name: "root", MountPoint: "/", Filesystem: "ext4"},
		{Name: "MyDisk", MountPoint: "/mnt/MyDisk", Filesystem: "exfat"},
		{Name: "nested", MountPoint: "/mnt/MyDisk/nested", Filesystem: "btrfs"},
	}
	cases := []struct {
		scanPath string
		wantName string
	}{
		{"/", "root"},
		{"/home/alice", "root"},
		{"/mnt/MyDisk", "MyDisk"},
		{"/mnt/MyDisk/photos", "MyDisk"},
		{"/mnt/MyDisk/nested/sub", "nested"},
		{"/mnt/MyDisk2", "root"},
	}
	for _, tc := range cases {
		got, ok := findEnclosingVolume(tc.scanPath, vols)
		if !ok || got.Name != tc.wantName {
			t.Errorf("findEnclosingVolume(%q) = %+v (ok=%v), want %q", tc.scanPath, got, ok, tc.wantName)
		}
	}
}

func TestSubtreeScanPreservesWatchesAndExclusions(t *testing.T) {
	tmp := evalTempDir(t)
	home := filepath.Join(tmp, "home")

	// 1. ~/.cache/huggingface/hub with duplicate files -> cache watch retained, scoped path, no dupe hashing
	hfSub := filepath.Join(home, ".cache", "huggingface", "hub")
	hfPayload := bytes.Repeat([]byte("HF_MODEL_"), 30000)
	for _, name := range []string{"m1.bin", "m2.bin"} {
		p := filepath.Join(hfSub, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, hfPayload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hfTarget, err := resolveTarget(hfSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfgDupe := testConfig(func(c *ScanConfig) {
		c.NoDupes = false
		c.DupeMinBytes = 200_000
		c.MinFileBytes = 4096
	})
	hfScan := scanFilesystem(hfTarget, cfgDupe, buildWatchedSpecs(hfTarget, home), home, time.Now())
	hfRep := buildReport(hfTarget, cfgDupe, hfScan, home, 0.1, time.Now())
	if len(hfRep.DuplicateGroups) != 0 {
		t.Errorf("expected no duplicate groups when scanning inside huggingface cache, got %+v", hfRep.DuplicateGroups)
	}
	hfF, ok := findFinding(hfRep.Findings, "huggingface_cache")
	if !ok {
		t.Fatalf("expected huggingface_cache finding on subtree scan, got %+v", hfRep.Findings)
	}
	if hfF.CleanupCommand != "" || !strings.Contains(hfF.InspectCommand, shellQuote(hfSub)) {
		t.Errorf("expected scoped inspectCmd and empty cleanupCmd, got inspect=%q cleanup=%q", hfF.InspectCommand, hfF.CleanupCommand)
	}
	if len(hfF.Paths) == 0 || !strings.HasPrefix(hfF.Paths[0].Path, hfSub) {
		t.Errorf("expected scoped finding paths under %s, got %+v", hfSub, hfF.Paths)
	}

	// 2. ~/.cache/uv/archive-v0 -> uv_dot_cache retained, cleanupCmd cleared, no dupe hashing
	uvSub := filepath.Join(home, ".cache", "uv", "archive-v0")
	writeSizedFile(t, filepath.Join(uvSub, "pkg.whl"), 32768, 'U')
	uvTarget, err := resolveTarget(uvSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	uvScan := scanFilesystem(uvTarget, testConfig(nil), buildWatchedSpecs(uvTarget, home), home, time.Now())
	uvRep := buildReport(uvTarget, testConfig(nil), uvScan, home, 0.1, time.Now())
	uvF, ok := findFinding(uvRep.Findings, "uv_dot_cache")
	if !ok || uvF.CleanupCommand != "" {
		t.Errorf("expected uv_dot_cache with cleared cleanupCmd on subtree scan, got %+v (ok=%v)", uvF, ok)
	}

	// 3. ~/Library/Application Support/MobileSync -> app_support_hotspots retained, no artifact finding
	msSub := filepath.Join(home, "Library", "Application Support", "MobileSync")
	writeSizedFile(t, filepath.Join(msSub, "package.json"), 128, '{')
	writeSizedFile(t, filepath.Join(msSub, "node_modules", "dep.js"), 16384, 'M')
	msTarget, err := resolveTarget(msSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	msScan := scanFilesystem(msTarget, testConfig(nil), buildWatchedSpecs(msTarget, home), home, time.Now())
	msRep := buildReport(msTarget, testConfig(nil), msScan, home, 0.1, time.Now())
	if _, ok := findFinding(msRep.Findings, "app_support_hotspots"); !ok {
		t.Errorf("expected app_support_hotspots on MobileSync subtree scan, got %+v", msRep.Findings)
	}
	for _, f := range msRep.Findings {
		if f.Category == "build_artifacts" {
			t.Errorf("unexpected build_artifacts finding inside MobileSync: %+v", f)
		}
	}

	// 4. ~/.nvm/versions/node/v22 -> inDotDir inherited, node_modules NOT flagged as artifact
	nvmSub := filepath.Join(home, ".nvm", "versions", "node", "v22")
	writeSizedFile(t, filepath.Join(nvmSub, "package.json"), 128, '{')
	writeSizedFile(t, filepath.Join(nvmSub, "node_modules", "npm", "cli.js"), 16384, 'N')
	nvmTarget, err := resolveTarget(nvmSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	nvmScan := scanFilesystem(nvmTarget, testConfig(nil), buildWatchedSpecs(nvmTarget, home), home, time.Now())
	nvmRep := buildReport(nvmTarget, testConfig(nil), nvmScan, home, 0.1, time.Now())
	for _, f := range nvmRep.Findings {
		if f.Category == "build_artifacts" {
			t.Errorf("unexpected build_artifacts finding inside ~/.nvm: %+v", f)
		}
	}

	// 5. Apps/Slack.app/Contents/Resources -> insidePackage inherited, node_modules NOT flagged
	appSub := filepath.Join(tmp, "Apps", "Slack.app", "Contents", "Resources")
	writeSizedFile(t, filepath.Join(appSub, "package.json"), 128, '{')
	writeSizedFile(t, filepath.Join(appSub, "node_modules", "dep.js"), 16384, 'A')
	appTarget, err := resolveTarget(appSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	appScan := scanFilesystem(appTarget, testConfig(nil), buildWatchedSpecs(appTarget, home), home, time.Now())
	appRep := buildReport(appTarget, testConfig(nil), appScan, home, 0.1, time.Now())
	for _, f := range appRep.Findings {
		if f.Category == "build_artifacts" {
			t.Errorf("unexpected build_artifacts finding inside .app bundle: %+v", f)
		}
	}

	// 6. Library/CloudStorage/OneDrive/Docs -> inCloud inherited (dataless excluded, no dupe hashing)
	cloudSub := filepath.Join(home, "Library", "CloudStorage", "OneDrive", "Docs")
	evicted := filepath.Join(cloudSub, "evicted.mov")
	if err := os.MkdirAll(cloudSub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evicted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(evicted, 5_000_000); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c1.bin", "c2.bin"} {
		if err := os.WriteFile(filepath.Join(cloudSub, name), hfPayload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cloudTarget, err := resolveTarget(cloudSub, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	otherHome := filepath.Join(tmp, "otherhome")
	cloudScan := scanFilesystem(cloudTarget, cfgDupe, buildWatchedSpecs(cloudTarget, otherHome), otherHome, time.Now())
	cloudRep := buildReport(cloudTarget, cfgDupe, cloudScan, otherHome, 0.1, time.Now())
	if cloudScan.datalessFilesCount != 1 {
		t.Errorf("expected 1 dataless file excluded in cloud subtree scan, got %d", cloudScan.datalessFilesCount)
	}
	if len(cloudRep.DuplicateGroups) != 0 {
		t.Errorf("expected no duplicate groups in cloud subtree scan, got %+v", cloudRep.DuplicateGroups)
	}
}

func TestArtifactDescendantDirMtime(t *testing.T) {
	tmp := evalTempDir(t)
	nmRoot := filepath.Join(tmp, "proj", "node_modules")
	writeSizedFile(t, filepath.Join(tmp, "proj", "package.json"), 128, '{')
	writeSizedFile(t, filepath.Join(nmRoot, "keep", "index.js"), 16384, 'K')
	removed := filepath.Join(nmRoot, "pkg", "empty_after_rm", "temp.js")
	writeSizedFile(t, removed, 4096, 'T')

	oldTime := time.Now().Add(-60 * 24 * time.Hour)
	backdateTree(t, nmRoot, oldTime)

	// Delete the file inside nested subdirectory; only the now-empty dir's mtime updates to today.
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}

	target, err := resolveTarget(tmp, false, "/Volumes", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(func(c *ScanConfig) {
		c.MinFileBytes = 4096
		c.StaleDays = 30
	})
	watched := buildWatchedSpecs(target, filepath.Join(tmp, "nohome"))
	scan := scanFilesystem(target, cfg, watched, filepath.Join(tmp, "nohome"), time.Now())
	rep := buildReport(target, cfg, scan, filepath.Join(tmp, "nohome"), 0.1, time.Now())

	if _, stale := findFinding(rep.Findings, "artifact_node_modules"); stale {
		t.Errorf("expected node_modules not to be stale after nested file deletion")
	}
	active, ok := findFinding(rep.Findings, "artifact_node_modules_active")
	if !ok || active.ReclaimScope != ScopeReview || active.ReclaimableBytes != nil {
		t.Errorf("expected artifact_node_modules_active (ScopeReview), got %+v (ok=%v)", active, ok)
	}
}
