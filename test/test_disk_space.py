#!/usr/bin/env python3
"""Unit, integration, and static checks for bin/disk-space."""
from __future__ import annotations

import ast
import importlib.machinery
import importlib.util
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "bin" / "disk-space"


def load_module() -> Any:
    loader = importlib.machinery.SourceFileLoader("disk_space_mod", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader("disk_space_mod", loader)
    assert spec is not None and spec.loader is not None
    mod: Any = importlib.util.module_from_spec(spec)
    sys.modules["disk_space_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


ds: Any = load_module()


def write_sized_file(path: Path, size_bytes: int, fill: bytes = b"A") -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    chunk = fill * min(65536, max(1, size_bytes))
    written = 0
    with open(path, "wb") as fh:
        while written < size_bytes:
            to_write = min(len(chunk), size_bytes - written)
            fh.write(chunk[:to_write])
            written += to_write
    st = os.stat(path)
    blocks: Any = getattr(st, "st_blocks", None)
    return int(blocks) * 512 if isinstance(blocks, int) else int(st.st_size)


def make_config(**overrides: Any) -> Any:
    defaults: dict[str, Any] = {
        "top_n": 20,
        "max_depth": 4,
        "min_dir_bytes": 4096,
        "min_file_bytes": 4096,
        "stale_days": 30,
        "stale_days_explicit": False,
        "dupe_min_bytes": 200_000,
        "no_dupes": False,
        "no_system_checks": True,
        "quiet": True,
    }
    defaults.update(overrides)
    return ds.ScanConfig(**defaults)


class DiskSpaceTests(unittest.TestCase):
    tmpdir: Path

    def setUp(self) -> None:
        self.tmpdir = Path(
            os.path.realpath(tempfile.mkdtemp(prefix="disk_space_test_"))
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_format_bytes_decimal_si(self) -> None:
        self.assertEqual(ds.format_bytes(0), "0 B")
        self.assertEqual(ds.format_bytes(999), "999 B")
        self.assertEqual(ds.format_bytes(1000), "1.0 KB")
        self.assertEqual(ds.format_bytes(1_500_000), "1.5 MB")
        self.assertEqual(ds.format_bytes(2_500_000_000), "2.5 GB")
        self.assertEqual(ds.format_bytes(1_250_000_000_000), "1.2 TB")
        self.assertEqual(ds.format_bytes(-2000), "-2.0 KB")
        self.assertEqual(ds.format_bytes(999_999), "1.0 MB")

    def test_build_walk_boundaries(self) -> None:
        devs, skips = ds.build_walk_boundaries("/", "boot", True, 10, 20)
        self.assertEqual(devs, {10, 20})
        self.assertEqual(
            skips, {"/Volumes", "/System/Volumes", "/dev", "/net", "/home", "/.vol"}
        )

        devs_linux, skips_linux = ds.build_walk_boundaries("/", "boot", False, 10, None)
        self.assertEqual(devs_linux, {10})
        self.assertNotIn("/home", skips_linux)
        self.assertEqual(skips_linux, {"/proc", "/sys", "/dev", "/run"})

        devs_ext, skips_ext = ds.build_walk_boundaries(
            "/Volumes/Backup", "external", True, 30, 20
        )
        self.assertEqual(devs_ext, {30})
        self.assertEqual(skips_ext, set())

        devs_sub, skips_sub = ds.build_walk_boundaries(
            "/Users/alice", "directory", True, 20, None
        )
        self.assertEqual(devs_sub, {20})
        self.assertEqual(skips_sub, set())

    def test_scanner_accuracy_hardlinks_symlinks_bundles_permissions(self) -> None:
        root = self.tmpdir / "scan_root"
        root.mkdir()

        a1 = write_sized_file(root / "dirA" / "file1.bin", 16384)
        a2 = write_sized_file(root / "dirA" / "file2.bin", 8192)
        (root / "dirB").mkdir()
        os.link(root / "dirA" / "file1.bin", root / "dirB" / "hardlink_file1.bin")

        os.symlink(root / "dirA" / "file1.bin", root / "dirB" / "sym_file.bin")
        os.symlink(root, root / "dirB" / "loop_dir")

        app_bin = write_sized_file(
            root / "Apps" / "Demo.app" / "Contents" / "MacOS" / "Demo", 12288
        )
        app_res = write_sized_file(
            root / "Apps" / "Demo.app" / "Contents" / "Resources" / "data.pak", 8192
        )

        locked_dir = root / "locked_dir"
        write_sized_file(locked_dir / "secret.bin", 4096)
        is_root = os.geteuid() == 0
        if not is_root:
            os.chmod(locked_dir, 0o000)

        try:
            target = ds.resolve_target(str(root), run_system_checks=False, is_darwin=True)
            cfg = make_config(min_dir_bytes=1, min_file_bytes=4096, no_dupes=True)
            watched = ds.build_watched_specs(target, home_dir=str(self.tmpdir / "nohome"))
            scan = ds.scan_filesystem(target, cfg, watched)

            expected_alloc = a1 + a2 + app_bin + app_res
            self.assertEqual(scan.scanned_allocated_bytes, expected_alloc)
            self.assertEqual(scan.root_node.total_allocated, expected_alloc)
            self.assertEqual(scan.files_scanned, 4)
            self.assertEqual(scan.hardlinks_deduped, 1)
            self.assertGreaterEqual(scan.symlinks_skipped, 2)
            if not is_root:
                self.assertEqual(scan.permission_denied_count, 1)

            report = ds.build_report(target, cfg, scan, 0.1)
            tree = report["space_tree"]
            self.assertEqual(tree["size_bytes"], expected_alloc)

            apps_node = next(c for c in tree["children"] if c["name"] == "Apps")
            demo_node = next(c for c in apps_node["children"] if c["name"] == "Demo.app")
            self.assertTrue(demo_node["is_package"])
            self.assertEqual(demo_node["size_bytes"], app_bin + app_res)
            self.assertEqual(demo_node["children"], [])
        finally:
            if not is_root and locked_dir.exists():
                os.chmod(locked_dir, 0o700)

    def test_build_artifact_detection_and_staleness(self) -> None:
        root = self.tmpdir / "projects"
        nm_outer = write_sized_file(root / "web" / "node_modules" / "pkg" / "index.js", 16384)
        nm_inner = write_sized_file(
            root / "web" / "node_modules" / "pkg" / "node_modules" / "sub" / "a.js", 8192
        )
        write_sized_file(root / "rustapp" / "Cargo.toml", 4096)
        rust_art = write_sized_file(root / "rustapp" / "target" / "debug" / "app", 16384)
        write_sized_file(root / "generic" / "target" / "not_an_artifact.bin", 16384)

        write_sized_file(root / "pyproj" / ".venv" / "pyvenv.cfg", 4096)
        py_lib = write_sized_file(root / "pyproj" / ".venv" / "lib" / "pkg.so", 16384)
        write_sized_file(root / "notpy" / "venv" / "data.bin", 16384)

        old_ts = time.time() - (60 * 86400)
        os.utime(root / "rustapp" / "target" / "debug" / "app", (old_ts, old_ts))
        os.utime(root / "rustapp" / "target" / "debug", (old_ts, old_ts))
        os.utime(root / "rustapp" / "target", (old_ts, old_ts))

        target = ds.resolve_target(str(root), run_system_checks=False, is_darwin=True)
        cfg = make_config(min_file_bytes=4096, stale_days=30, no_dupes=True)
        watched = ds.build_watched_specs(target, home_dir=str(self.tmpdir / "nohome"))
        scan = ds.scan_filesystem(target, cfg, watched)

        by_kind: dict[str, list[Any]] = {}
        for acc in scan.artifact_accs:
            by_kind.setdefault(acc.kind, []).append(acc)

        self.assertEqual(len(by_kind.get("node_modules", [])), 1)
        self.assertEqual(by_kind["node_modules"][0].allocated_bytes, nm_outer + nm_inner)

        self.assertEqual(len(by_kind.get("rust-target", [])), 1)
        self.assertEqual(by_kind["rust-target"][0].allocated_bytes, rust_art)

        self.assertEqual(len(by_kind.get("python-venv", [])), 1)
        self.assertGreaterEqual(by_kind["python-venv"][0].allocated_bytes, py_lib)

        report = ds.build_report(target, cfg, scan, 0.1)
        opt_ids = {o["id"]: o for o in report["optimizations"]}
        self.assertIn("artifact_node_modules", opt_ids)
        self.assertIn("artifact_rust-target", opt_ids)
        self.assertIn("artifact_python-venv", opt_ids)
        self.assertIn("1 stale >= 30d", opt_ids["artifact_rust-target"]["detail"])

    def test_duplicate_detection_partial_vs_full_and_exclusions(self) -> None:
        root = self.tmpdir / "dupes"
        size = 300_000
        head = b"H" * 70_000
        tail = b"T" * 70_000
        mid_a = b"M" * (size - len(head) - len(tail))
        mid_b = b"N" * (size - len(head) - len(tail))

        payload_a = head + mid_a + tail
        payload_b = head + mid_b + tail

        for p, data in (
            (root / "docs" / "copy1.bin", payload_a),
            (root / "docs" / "copy2.bin", payload_a),
            (root / "docs" / "same_ends_diff_middle.bin", payload_b),
            (root / ".Trash" / "trashed_copy.bin", payload_a),
            (root / "Library" / "CloudStorage" / "OneDrive" / "cloud_copy.bin", payload_a),
        ):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)

        target = ds.resolve_target(str(root), run_system_checks=False, is_darwin=True)
        cfg = make_config(dupe_min_bytes=200_000, min_file_bytes=200_000, no_dupes=False)
        watched = ds.build_watched_specs(target, home_dir=str(root))
        scan = ds.scan_filesystem(target, cfg, watched)
        report = ds.build_report(target, cfg, scan, 0.1)

        groups = report["duplicate_groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(
            set(groups[0]["paths"]),
            {str(root / "docs" / "copy1.bin"), str(root / "docs" / "copy2.bin")},
        )
        st_copy = os.stat(root / "docs" / "copy1.bin")
        blocks: Any = getattr(st_copy, "st_blocks", None)
        expected_alloc = int(blocks) * 512 if isinstance(blocks, int) else int(st_copy.st_size)
        self.assertEqual(groups[0]["reclaimable_bytes"], expected_alloc)

        cfg_no_dupe = make_config(dupe_min_bytes=200_000, no_dupes=True)
        scan2 = ds.scan_filesystem(target, cfg_no_dupe, watched)
        report2 = ds.build_report(target, cfg_no_dupe, scan2, 0.1)
        self.assertEqual(report2["duplicate_groups"], [])

    def test_cache_deduplication_and_external_volume_isolation(self) -> None:
        home = self.tmpdir / "fake_home"
        hb_bytes = write_sized_file(home / "Library" / "Caches" / "Homebrew" / "foo.tar.gz", 32768)
        pip_bytes = write_sized_file(home / "Library" / "Caches" / "pip" / "bar.whl", 24576)
        other_bytes = write_sized_file(home / "Library" / "Caches" / "OtherApp" / "cache.dat", 40960)

        target = ds.resolve_target(str(home), run_system_checks=False, is_darwin=True)
        cfg = make_config(min_file_bytes=4096, no_dupes=True)
        watched = ds.build_watched_specs(target, home_dir=str(home))
        scan = ds.scan_filesystem(target, cfg, watched)
        report = ds.build_report(target, cfg, scan, 0.1)

        opts = {o["id"]: o for o in report["optimizations"]}
        self.assertEqual(opts["homebrew_cache"]["reclaimable_bytes"], hb_bytes)
        self.assertEqual(opts["pip_library_cache"]["reclaimable_bytes"], pip_bytes)
        self.assertEqual(opts["user_library_caches"]["reclaimable_bytes"], other_bytes)
        other_paths = [p["path"] for p in opts["user_library_caches"]["paths"]]
        self.assertEqual(other_paths, [str(home / "Library" / "Caches" / "OtherApp")])

        vols_root = self.tmpdir / "Volumes"
        ext_disk = vols_root / "MyDisk"
        write_sized_file(ext_disk / ".Trashes" / "501" / "old.zip", 16384)
        write_sized_file(ext_disk / ".Spotlight-V100" / "store.db", 12288)
        write_sized_file(ext_disk / "Installers" / "App.dmg", 32768)
        write_sized_file(ext_disk / "Repo" / "node_modules" / "x" / "y.js", 16384)

        ext_target = ds.resolve_target(
            "mydisk",
            run_system_checks=False,
            volumes_dir=str(vols_root),
            is_darwin=True,
        )
        self.assertEqual(ext_target.kind, "external")
        ext_watched = ds.build_watched_specs(ext_target, home_dir=str(home))
        self.assertFalse(any("homebrew" in w.opt_id for w in ext_watched.values()))
        ext_scan = ds.scan_filesystem(ext_target, cfg, ext_watched)
        ext_report = ds.build_report(ext_target, cfg, ext_scan, 0.1)
        ext_opt_ids = {o["id"] for o in ext_report["optimizations"]}
        self.assertIn("volume_trashes", ext_opt_ids)
        self.assertIn("volume_spotlight", ext_opt_ids)
        self.assertIn("large_installers", ext_opt_ids)
        self.assertIn("artifact_node_modules", ext_opt_ids)

    def test_macos_and_docker_parsers(self) -> None:
        apfs_diskutil = plistlib.dumps(
            {
                "VolumeName": "Macintosh HD",
                "FilesystemType": "apfs",
                "DeviceIdentifier": "disk3s5",
                "DeviceNode": "/dev/disk3s5",
                "BusProtocol": "Apple Fabric",
                "Internal": True,
                "APFSContainerSize": 1_000_000_000_000,
                "APFSContainerFree": 120_000_000_000,
                "PurgeableSpace": 15_000_000_000,
            }
        )
        parsed_apfs = ds.parse_diskutil_info_plist(apfs_diskutil)
        self.assertEqual(parsed_apfs["VolumeName"], "Macintosh HD")
        self.assertEqual(parsed_apfs["APFSContainerFree"], 120_000_000_000)

        exfat_diskutil = plistlib.dumps(
            {
                "VolumeName": "Samsung T7",
                "FilesystemType": "exfat",
                "DeviceIdentifier": "disk4s1",
                "DeviceNode": "/dev/disk4s1",
                "BusProtocol": "USB",
                "Internal": False,
                "TotalSize": 2_000_000_000_000,
                "FreeSpace": 500_000_000_000,
            }
        )
        parsed_exfat = ds.parse_diskutil_info_plist(exfat_diskutil)
        self.assertEqual(parsed_exfat["FilesystemType"], "exfat")
        self.assertFalse(parsed_exfat["Internal"])

        apfs_list_plist = plistlib.dumps(
            {
                "Containers": [
                    {
                        "ContainerReference": "disk3",
                        "CapacityCeiling": 1_000_000_000_000,
                        "CapacityFree": 120_000_000_000,
                        "Volumes": [
                            {
                                "DeviceIdentifier": "disk3s1",
                                "Name": "Macintosh HD",
                                "Roles": ["System"],
                                "CapacityInUse": 11_000_000_000,
                            },
                            {
                                "DeviceIdentifier": "disk3s5",
                                "Name": "Data",
                                "Roles": ["Data"],
                                "CapacityInUse": 850_000_000_000,
                            },
                            {
                                "DeviceIdentifier": "disk3s6",
                                "Name": "VM",
                                "Roles": ["VM"],
                                "CapacityInUse": 4_000_000_000,
                            },
                            {
                                "DeviceIdentifier": "disk3s2",
                                "Name": "Preboot",
                                "Roles": ["Preboot"],
                                "CapacityInUse": 2_500_000_000,
                            },
                            {
                                "DeviceIdentifier": "disk3s3",
                                "Name": "Recovery",
                                "Roles": ["Recovery"],
                                "CapacityInUse": 1_500_000_000,
                            },
                        ],
                    }
                ]
            }
        )
        apfs_info = ds.parse_apfs_list_plist(apfs_list_plist, "disk3s5", True)
        self.assertIsNotNone(apfs_info)
        assert apfs_info is not None
        self.assertEqual(apfs_info["container_ref"], "disk3")
        self.assertEqual(apfs_info["sibling_volumes_bytes"], 8_000_000_000)

        snaps_plist = plistlib.dumps(
            {
                "Snapshots": [
                    {"SnapshotName": "com.apple.os.update-ABCD1234", "Purgeable": False},
                    {
                        "SnapshotName": "com.apple.TimeMachine.2026-12-16-100000.local",
                        "Purgeable": True,
                    },
                ]
            }
        )
        snaps = ds.parse_apfs_snapshots_plist(snaps_plist)
        self.assertEqual(len(snaps), 2)

        tm_out = (
            "Snapshots for disk /:\n"
            "com.apple.TimeMachine.2026-12-16-100000.local\n"
            "com.apple.TimeMachine.2026-12-17-100000.local\n"
        )
        tm_snaps = ds.parse_tmutil_snapshots(tm_out)
        self.assertEqual(len(tm_snaps), 2)

        docker_ndjson = "\n".join(
            [
                '{"Active":"2","Reclaimable":"4.5GB (50%)","Size":"9.0GB","TotalCount":"6","Type":"Images"}',
                '{"Active":"0","Reclaimable":"1.2GB (100%)","Size":"1.2GB","TotalCount":"3","Type":"Build Cache"}',
            ]
        )
        docker_rows = ds.parse_docker_df_output(docker_ndjson)
        self.assertEqual(len(docker_rows), 2)
        self.assertEqual(docker_rows[0]["reclaimable_bytes"], 4_500_000_000)
        self.assertEqual(docker_rows[1]["size_bytes"], 1_200_000_000)

    def test_cli_end_to_end(self) -> None:
        fixture = self.tmpdir / "cli_fixture"
        write_sized_file(fixture / "Movies" / "clip.mp4", 65536)
        write_sized_file(fixture / "Installer.dmg", 32768)

        help_proc = subprocess.run(
            [str(SCRIPT_PATH), "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("disk-space", help_proc.stdout)

        list_proc = subprocess.run(
            [str(SCRIPT_PATH), "--list", "--no-system-checks", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(list_proc.returncode, 0)
        list_data = json.loads(list_proc.stdout)
        self.assertIn("volumes", list_data)
        self.assertGreaterEqual(len(list_data["volumes"]), 1)

        out_json = self.tmpdir / "report.json"
        out_md = self.tmpdir / "report.md"

        p_text = subprocess.run(
            [
                str(SCRIPT_PATH),
                str(fixture),
                "--no-system-checks",
                "--no-color",
                "--min-dir-mb",
                "0.01",
                "--min-file-mb",
                "0.01",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_text.returncode, 0, p_text.stderr)
        self.assertIn("Storage Overview", p_text.stdout)
        self.assertIn("Optimization Opportunities", p_text.stdout)

        p_json = subprocess.run(
            [
                str(SCRIPT_PATH),
                str(fixture),
                "--no-system-checks",
                "--min-dir-mb",
                "0.01",
                "--min-file-mb",
                "0.01",
                "-o",
                str(out_json),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_json.returncode, 0, p_json.stderr)
        report_json = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(report_json["schema_version"], "1.0")
        for key in (
            "volume",
            "space_tree",
            "optimizations",
            "largest_files",
            "file_categories",
            "age_distribution",
            "duplicate_groups",
            "access_issues",
            "ai_analysis_hints",
        ):
            self.assertIn(key, report_json)

        p_ai = subprocess.run(
            [
                str(SCRIPT_PATH),
                str(fixture),
                "--no-system-checks",
                "--min-dir-mb",
                "0.01",
                "--min-file-mb",
                "0.01",
                "-o",
                str(out_md),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ai.returncode, 0, p_ai.stderr)
        md_text = out_md.read_text(encoding="utf-8")
        self.assertIn("# Disk Space Analysis Report:", md_text)
        self.assertIn("## Prioritized Optimization Opportunities", md_text)
        self.assertIn("## Agent Analysis Guide", md_text)

    @unittest.skipUnless(sys.platform == "darwin", "macOS only")
    def test_macos_live_system_checks(self) -> None:
        list_proc = subprocess.run(
            [str(SCRIPT_PATH), "--list", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(list_proc.returncode, 0, list_proc.stderr)
        list_data = json.loads(list_proc.stdout)
        self.assertIn("volumes", list_data)
        boot_vols = [v for v in list_data["volumes"] if v["kind"] == "boot"]
        self.assertGreaterEqual(len(boot_vols), 1)
        self.assertNotEqual(boot_vols[0]["filesystem"], "")

        fixture = self.tmpdir / "macos_live_fixture"
        write_sized_file(fixture / "sample.bin", 32768)
        scan_proc = subprocess.run(
            [
                str(SCRIPT_PATH),
                str(fixture),
                "--format",
                "json",
                "--min-dir-mb",
                "0.01",
                "--min-file-mb",
                "0.01",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(scan_proc.returncode, 0, scan_proc.stderr)
        report = json.loads(scan_proc.stdout)
        vol = report["volume"]
        self.assertIsInstance(vol["macos_version"], str)
        self.assertGreater(len(vol["macos_version"]), 0)
        self.assertNotEqual(vol["filesystem"], "unknown")

    def test_ast_python39_and_codeql_hygiene(self) -> None:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)

        match_cls = getattr(ast, "Match", None)
        for node in ast.walk(tree):
            if match_cls is not None and isinstance(node, match_cls):
                lineno = getattr(node, "lineno", "?")
                self.fail(f"Found Python 3.10+ match statement at line {lineno}")

            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        self.fail(f"shell=True found at line {node.lineno}")
                    if kw.arg == "slots":
                        self.fail(
                            f"dataclass slots=True (Python 3.10+) found at line {node.lineno}"
                        )

            if isinstance(node, ast.Attribute) and node.attr in ("md5", "sha1"):
                self.fail(f"Weak hash {node.attr} found at line {node.lineno}")

            if isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    self.fail(f"Bare except: found at line {node.lineno}")
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    self.fail(f"Empty pass-only except handler at line {node.lineno}")

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.assertIsNotNone(
                    node.returns, f"Function {node.name} missing return annotation"
                )
                for arg in node.args.args + node.args.kwonlyargs:
                    if arg.arg in ("self", "cls"):
                        continue
                    self.assertIsNotNone(
                        arg.annotation,
                        f"Parameter {arg.arg} in {node.name} missing type annotation",
                    )

                assigned: dict[str, int] = {}
                loaded: set[str] = set()
                for arg in node.args.args + node.args.kwonlyargs:
                    if arg.arg not in ("self", "cls"):
                        assigned[arg.arg] = node.lineno
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name):
                        if isinstance(sub.ctx, ast.Store):
                            assigned.setdefault(sub.id, sub.lineno)
                        elif isinstance(sub.ctx, ast.Load):
                            loaded.add(sub.id)
                for var_name, var_line in assigned.items():
                    if var_name.startswith("_") or var_name in loaded:
                        continue
                    self.fail(
                        f"Unused variable/parameter {var_name!r} in {node.name} (line {var_line})"
                    )

            if isinstance(node, ast.JoinedStr):
                for fv in node.values:
                    if isinstance(fv, ast.FormattedValue):
                        fseg = ast.get_source_segment(source, fv.value)
                        if fseg and "\\" in fseg:
                            self.fail(
                                f"Backslash in f-string expr at line {node.lineno}: {fseg}"
                            )

        imported_names: list[tuple[str, int]] = []
        used_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_names.append(
                        (alias.asname or alias.name.split(".")[0], node.lineno)
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.module == "__future__":
                    continue
                for alias in node.names:
                    imported_names.append((alias.asname or alias.name, node.lineno))
            elif isinstance(node, ast.Name):
                used_names.add(node.id)
        for name, lineno in imported_names:
            self.assertIn(name, used_names, f"Unused import {name!r} at line {lineno}")

    def test_sparse_cloud_hotspots_and_linux_mounts(self) -> None:
        mounts_sample = (
            "sysfs /sys sysfs rw 0 0\n"
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n"
            "/dev/sda1 /mnt/My\\040Drive exfat rw 0 0\n"
            "tmpfs /run tmpfs rw 0 0\n"
            "/dev/sda1 /mnt/My\\040Drive exfat rw 0 0\n"
        )
        parsed_mounts = ds.parse_linux_mounts(mounts_sample)
        self.assertEqual(
            parsed_mounts,
            [
                ("/dev/nvme0n1p2", "/", "ext4"),
                ("/dev/sda1", "/mnt/My Drive", "exfat"),
            ],
        )

        home = self.tmpdir / "home_extra"
        cloud_file = home / "Library" / "CloudStorage" / "Drive" / "evicted.mov"
        cloud_file.parent.mkdir(parents=True, exist_ok=True)
        with open(cloud_file, "wb") as fh:
            fh.truncate(10_000_000)

        sparse_file = home / "VM" / "disk.raw"
        sparse_file.parent.mkdir(parents=True, exist_ok=True)
        with open(sparse_file, "wb") as fh:
            fh.seek(10_000_000)
            fh.write(b"X" * 16384)
        sparse_st = os.stat(sparse_file)
        sparse_blocks: Any = getattr(sparse_st, "st_blocks", None)
        sparse_alloc = (
            int(sparse_blocks) * 512
            if isinstance(sparse_blocks, int)
            else int(sparse_st.st_size)
        )
        expected_sparse = ds.is_sparse_allocation(int(sparse_st.st_size), sparse_alloc)

        self.assertTrue(ds.is_sparse_allocation(5_000_000, 16384))
        self.assertFalse(ds.is_sparse_allocation(5_000_000, 5_000_000))
        self.assertFalse(ds.is_sparse_allocation(0, 0))
        self.assertTrue(ds.is_sparse_allocation(100_000, 84_999))
        self.assertFalse(ds.is_sparse_allocation(100_000, 85_000))

        target = ds.resolve_target(str(home), run_system_checks=False, is_darwin=True)
        cfg = make_config(min_dir_bytes=4096, min_file_bytes=4096, no_dupes=True)
        watched = ds.build_watched_specs(target, home_dir=str(home))
        scan = ds.scan_filesystem(target, cfg, watched)

        self.assertEqual(scan.dataless_files_count, 1)
        self.assertEqual(scan.dataless_logical_bytes, 10_000_000)
        sparse_entries = [f for f in scan.largest_files if f["path"] == str(sparse_file)]
        self.assertEqual(len(sparse_entries), 1)
        self.assertEqual(sparse_entries[0]["is_sparse"], expected_sparse)
        if sys.platform.startswith("linux"):
            self.assertTrue(expected_sparse)

        hotspot_home = self.tmpdir / "hotspot_home"
        write_sized_file(hotspot_home / "Movies" / "RawFootage" / "take1.mp4", 65536)
        hotspot_target = ds.resolve_target(
            str(hotspot_home), run_system_checks=False, is_darwin=True
        )
        hotspot_watched = ds.build_watched_specs(
            hotspot_target, home_dir=str(hotspot_home)
        )
        hotspot_scan = ds.scan_filesystem(hotspot_target, cfg, hotspot_watched)
        report = ds.build_report(hotspot_target, cfg, hotspot_scan, 0.1)
        hotspots = report["ai_analysis_hints"]["unclassified_hotspots"]
        hotspot_paths = {h["path"] for h in hotspots}
        self.assertTrue(
            any(p.startswith(str(hotspot_home / "Movies")) for p in hotspot_paths),
            f"Expected Movies hotspot in {hotspot_paths}",
        )
        self.assertTrue(
            any(
                "Movies" in cmd
                for cmd in report["ai_analysis_hints"]["recommended_follow_ups"]
            )
        )

        vols = ds.list_volumes(run_system_checks=False)
        for fmt in ("text", "json", "ai"):
            rendered = ds.format_volumes_list(vols, fmt, False)
            self.assertGreater(len(rendered), 0)


if __name__ == "__main__":
    unittest.main()
