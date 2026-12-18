//go:build darwin

package main

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	var dev uint64
	if st.Dev >= 0 {
		dev = uint64(st.Dev)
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
		dev:            dev,
		ino:            st.Ino,
		nlink:          uint64(st.Nlink),
		allocatedBytes: alloc,
		logicalBytes:   fi.Size(),
		isDataless:     (st.Flags & SFDataless) != 0,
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

func cInt8String(raw []int8) string {
	buf := make([]byte, 0, len(raw))
	for _, c := range raw {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return strings.TrimSpace(string(buf))
}

func statFSType(path string) string {
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(path, &sfs); err != nil {
		return ""
	}
	return cInt8String(sfs.Fstypename[:])
}

func mountPointFor(path string) string {
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(path, &sfs); err != nil {
		return "/"
	}
	mp := filepath.Clean(cInt8String(sfs.Mntonname[:]))
	if mp == "" || mp == "." {
		return "/"
	}
	return mp
}

func isMountPoint(path string) bool {
	clean := filepath.Clean(path)
	if clean == "/" {
		return true
	}
	resolved := clean
	if rp, err := filepath.EvalSymlinks(clean); err == nil {
		resolved = filepath.Clean(rp)
	}
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(resolved, &sfs); err != nil {
		return false
	}
	mnt := filepath.Clean(cInt8String(sfs.Mntonname[:]))
	return mnt == resolved || mnt == clean
}

func listVolumes(runSystemChecks bool, volumesDir string) []VolumeListing {
	bootName := "Macintosh HD"
	type volTarget struct {
		name       string
		mountPoint string
		statPath   string
		kind       string
	}
	var external []volTarget

	if entries, err := os.ReadDir(volumesDir); err == nil {
		sort.Slice(entries, func(i, j int) bool {
			return strings.ToLower(entries[i].Name()) < strings.ToLower(entries[j].Name())
		})
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			epath := filepath.Join(volumesDir, e.Name())
			if e.Type()&os.ModeSymlink != 0 {
				if rp, err := filepath.EvalSymlinks(epath); err == nil && rp == "/" {
					bootName = e.Name()
				}
				continue
			}
			if isMountPoint(epath) {
				external = append(external, volTarget{
					name:       e.Name(),
					mountPoint: epath,
					statPath:   epath,
					kind:       "external",
				})
			}
		}
	}

	bootStat := "/"
	if _, err := os.Stat("/System/Volumes/Data"); err == nil {
		bootStat = "/System/Volumes/Data"
	}

	targets := append([]volTarget{{
		name:       bootName,
		mountPoint: "/",
		statPath:   bootStat,
		kind:       "boot",
	}}, external...)

	var listings []VolumeListing
	for _, t := range targets {
		total, used, free, err := statFS(t.statPath)
		if err != nil {
			continue
		}
		name := t.name
		fsType := statFSType(t.statPath)
		if fsType == "" {
			fsType = "unknown"
		}
		devNode := ""
		bus := ""
		var internalPtr *bool

		if runSystemChecks {
			if info := collectDiskutilInfo(t.statPath, nil); info != nil {
				if s := plistString(info, "FilesystemType"); s != "" {
					fsType = s
				}
				devNode = plistString(info, "DeviceNode")
				bus = plistString(info, "BusProtocol")
				if bus == "" {
					bus = plistString(info, "Protocol")
				}
				if b, ok := plistBool(info, "Internal"); ok {
					bVal := b
					internalPtr = &bVal
				}
				if vn := plistString(info, "VolumeName"); vn != "" && !(t.kind == "boot" && bootName != "Macintosh HD") {
					name = vn
				}
				if cTotal, ok := plistInt64(info, "APFSContainerSize"); ok && cTotal > 0 {
					total = cTotal
				} else if tSize, ok := plistInt64(info, "TotalSize"); ok && tSize > 0 {
					total = tSize
				}
				if cFree, ok := plistInt64(info, "APFSContainerFree"); ok && cFree >= 0 {
					free = cFree
					if total >= free {
						used = total - free
					} else {
						used = 0
					}
				} else if fSpace, ok := plistInt64(info, "FreeSpace"); ok && fSpace >= 0 {
					free = fSpace
					if total >= free {
						used = total - free
					} else {
						used = 0
					}
				}
			}
		}

		var devID uint64
		hasDev := false
		if fi, err := os.Stat(t.statPath); err == nil {
			if meta, ok := statMeta(fi); ok {
				devID = meta.dev
				hasDev = true
			}
		}
		usedPct := 0.0
		if total > 0 {
			usedPct = math.Round((float64(used)/float64(total))*1000) / 10
		}
		listings = append(listings, VolumeListing{
			Name:        name,
			MountPoint:  t.mountPoint,
			StatPath:    t.statPath,
			Kind:        t.kind,
			Filesystem:  fsType,
			Device:      devNode,
			BusProtocol: bus,
			Internal:    internalPtr,
			TotalBytes:  total,
			TotalHuman:  formatBytes(total),
			UsedBytes:   used,
			UsedHuman:   formatBytes(used),
			FreeBytes:   free,
			FreeHuman:   formatBytes(free),
			UsedPercent: usedPct,
			dev:         devID,
			hasDev:      hasDev,
		})
	}
	return listings
}
