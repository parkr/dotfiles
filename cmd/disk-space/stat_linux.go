//go:build linux

package main

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

type fileMeta struct {
	dev            uint64
	ino            uint64
	nlink          uint64
	allocatedBytes int64
	logicalBytes   int64
	isDataless     bool
	modTime        time.Time
}

func clampMulUint64(count uint64, blockSize int64) int64 {
	if count == 0 || blockSize <= 0 {
		return 0
	}
	bs := uint64(blockSize)
	if count > math.MaxInt64/bs {
		return math.MaxInt64
	}
	return int64(count * bs)
}

func statMeta(fi os.FileInfo) (fileMeta, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileMeta{}, false
	}
	var alloc int64
	if st.Blocks > 0 {
		if st.Blocks > math.MaxInt64/512 {
			alloc = math.MaxInt64
		} else {
			alloc = st.Blocks * 512
		}
	}
	return fileMeta{
		dev:            uint64(st.Dev),
		ino:            st.Ino,
		nlink:          uint64(st.Nlink),
		allocatedBytes: alloc,
		logicalBytes:   fi.Size(),
		isDataless:     false,
		modTime:        fi.ModTime(),
	}, true
}

func statFS(path string) (int64, int64, int64, error) {
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(path, &sfs); err != nil {
		return 0, 0, 0, err
	}
	bsize := int64(sfs.Bsize)
	total := clampMulUint64(sfs.Blocks, bsize)
	freeUser := clampMulUint64(sfs.Bavail, bsize)
	var usedBlocks uint64
	if sfs.Blocks > sfs.Bfree {
		usedBlocks = sfs.Blocks - sfs.Bfree
	}
	used := clampMulUint64(usedBlocks, bsize)
	return total, used, freeUser, nil
}

func linuxFSTypeFromMagic(magic int64) string {
	switch magic {
	case 0xEF53:
		return "ext4"
	case 0x01021994:
		return "tmpfs"
	case 0x9123683E:
		return "btrfs"
	case 0x58465342:
		return "xfs"
	case 0x2FC12FC1:
		return "zfs"
	case 0xCA451A4E:
		return "bcachefs"
	case 0x7461636F:
		return "ocfs2"
	case 0x794C7630:
		return "overlay"
	case 0x2011BAB0:
		return "exfat"
	case 0x4D44:
		return "vfat"
	case 0x5346544E:
		return "ntfs"
	case 0x7366746E:
		return "ntfs3"
	case 0x65735546:
		return "fuse"
	case 0x6969:
		return "nfs"
	case 0xFE534D42:
		return "smb3"
	case 0xFF534D42:
		return "cifs"
	default:
		return ""
	}
}

func statFSType(path string) string {
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(path, &sfs); err != nil {
		return ""
	}
	return linuxFSTypeFromMagic(int64(sfs.Type))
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

func isMountPoint(path string) bool {
	clean := filepath.Clean(path)
	if clean == "/" {
		return true
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return false
	}
	pfi, err := os.Lstat(filepath.Dir(clean))
	if err != nil {
		return false
	}
	m, ok1 := statMeta(fi)
	pm, ok2 := statMeta(pfi)
	if !ok1 || !ok2 {
		return false
	}
	return m.dev != pm.dev
}

func listVolumes(_ bool, _ string) []VolumeListing {
	raw, err := os.ReadFile("/proc/mounts")
	content := string(raw)
	if err != nil {
		content = "rootfs / unknown rw 0 0\n"
	}
	mounts := parseLinuxMounts(content)
	sort.Slice(mounts, func(i, j int) bool {
		if mounts[i].MountPoint == "/" {
			return true
		}
		if mounts[j].MountPoint == "/" {
			return false
		}
		return mounts[i].MountPoint < mounts[j].MountPoint
	})

	type devKey struct {
		device string
		devID  uint64
	}
	seenDevs := map[devKey]bool{}
	var listings []VolumeListing

	for _, m := range mounts {
		fi, err := os.Stat(m.MountPoint)
		if err != nil {
			continue
		}
		meta, ok := statMeta(fi)
		if !ok {
			continue
		}
		total, used, free, err := statFS(m.MountPoint)
		if err != nil || total <= 0 {
			continue
		}
		dk := devKey{device: m.Device, devID: meta.dev}
		if seenDevs[dk] {
			continue
		}
		seenDevs[dk] = true

		kind := "external"
		if m.MountPoint == "/" {
			kind = "boot"
		}
		name := filepath.Base(m.MountPoint)
		if name == "" || name == "/" {
			name = "root"
		}
		usedPct := math.Round((float64(used)/float64(total))*1000) / 10
		var internalPtr *bool
		if kind == "boot" {
			tVal := true
			internalPtr = &tVal
		}
		listings = append(listings, VolumeListing{
			Name:        name,
			MountPoint:  m.MountPoint,
			StatPath:    m.MountPoint,
			Kind:        kind,
			Filesystem:  m.FSType,
			Device:      m.Device,
			Internal:    internalPtr,
			TotalBytes:  total,
			TotalHuman:  formatBytes(total),
			UsedBytes:   used,
			UsedHuman:   formatBytes(used),
			FreeBytes:   free,
			FreeHuman:   formatBytes(free),
			UsedPercent: usedPct,
			dev:         meta.dev,
			hasDev:      true,
		})
	}
	return listings
}
