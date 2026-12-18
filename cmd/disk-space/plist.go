package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// parsePlist decodes an Apple XML plist into nested Go maps, slices, and scalars.
func parsePlist(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			return parsePlistElement(dec)
		}
	}
}

func parsePlistElement(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return parsePlistValue(dec, t)
		case xml.EndElement:
			return nil, nil
		}
	}
}

func parsePlistValue(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := make(map[string]any)
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local != "key" {
					return nil, fmt.Errorf("expected <key> in plist <dict>, got <%s>", t.Name.Local)
				}
				key, err := readPlistText(dec, t.Name.Local)
				if err != nil {
					return nil, err
				}
				val, err := parsePlistElement(dec)
				if err != nil {
					return nil, err
				}
				m[key] = val
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return m, nil
				}
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				val, err := parsePlistValue(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return arr, nil
				}
			}
		}
	case "string", "date", "data":
		return readPlistText(dec, start.Name.Local)
	case "integer":
		txt, err := readPlistText(dec, "integer")
		if err != nil {
			return nil, err
		}
		return strconv.ParseInt(strings.TrimSpace(txt), 10, 64)
	case "real":
		txt, err := readPlistText(dec, "real")
		if err != nil {
			return nil, err
		}
		return strconv.ParseFloat(strings.TrimSpace(txt), 64)
	case "true":
		if err := skipToEnd(dec, "true"); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := skipToEnd(dec, "false"); err != nil {
			return nil, err
		}
		return false, nil
	default:
		if err := skipToEnd(dec, start.Name.Local); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func readPlistText(dec *xml.Decoder, tag string) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local == tag {
				return b.String(), nil
			}
		}
	}
}

func skipToEnd(dec *xml.Decoder, tag string) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == tag {
				depth++
			}
		case xml.EndElement:
			if t.Name.Local == tag {
				depth--
			}
		}
	}
	return nil
}

func plistString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func plistInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	return n, ok
}

func plistBool(m map[string]any, key string) (bool, bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func parseDiskutilInfo(data []byte) (map[string]any, error) {
	val, err := parsePlist(data)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return m, nil
}

func parseAPFSList(data []byte, targetDeviceID string, isBoot bool) (*APFSInfo, error) {
	val, err := parsePlist(data)
	if err != nil {
		return nil, err
	}
	root, ok := val.(map[string]any)
	if !ok {
		return nil, nil
	}
	rawContainers, ok := root["Containers"].([]any)
	if !ok {
		return nil, nil
	}

	cleanDev := strings.TrimPrefix(targetDeviceID, "/dev/")
	var matched map[string]any
	var roleFallback map[string]any

	for _, item := range rawContainers {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		vols, ok := c["Volumes"].([]any)
		if !ok {
			continue
		}
		rolesSeen := map[string]bool{}
		for _, rv := range vols {
			v, ok := rv.(map[string]any)
			if !ok {
				continue
			}
			devID := plistString(v, "DeviceIdentifier")
			if cleanDev != "" && devID == cleanDev {
				matched = c
				break
			}
			if rawRoles, ok := v["Roles"].([]any); ok {
				for _, rr := range rawRoles {
					if rs, ok := rr.(string); ok {
						rolesSeen[rs] = true
					}
				}
			}
		}
		if matched != nil {
			break
		}
		if isBoot && roleFallback == nil && rolesSeen["Data"] && rolesSeen["System"] {
			roleFallback = c
		}
	}

	if matched == nil {
		matched = roleFallback
	}

	if matched == nil {
		return nil, nil
	}

	rawVols, _ := matched["Volumes"].([]any)
	var apfsVols []APFSVolumeInfo
	var siblingBytes int64

	for _, rv := range rawVols {
		v, ok := rv.(map[string]any)
		if !ok {
			continue
		}
		devID := plistString(v, "DeviceIdentifier")
		name := plistString(v, "Name")
		if name == "" {
			name = devID
		}
		if name == "" {
			name = "Untitled"
		}
		var roles []string
		hasSystem := false
		hasData := false
		if rawRoles, ok := v["Roles"].([]any); ok {
			for _, rr := range rawRoles {
				if rs, ok := rr.(string); ok {
					roles = append(roles, rs)
					if rs == "System" {
						hasSystem = true
					} else if rs == "Data" {
						hasData = true
					}
				}
			}
		}
		capUse, _ := plistInt64(v, "CapacityInUse")
		apfsVols = append(apfsVols, APFSVolumeInfo{
			Name:               name,
			DeviceID:           devID,
			Roles:              roles,
			CapacityInUseBytes: capUse,
			CapacityInUseHuman: formatBytes(capUse),
		})
		isScanned := false
		if isBoot {
			isScanned = hasSystem || hasData || (cleanDev != "" && devID == cleanDev)
		} else {
			isScanned = cleanDev != "" && devID == cleanDev
		}
		if !isScanned {
			siblingBytes += capUse
		}
	}

	cSize, _ := plistInt64(matched, "CapacityCeiling")
	cFree, _ := plistInt64(matched, "CapacityFree")
	return &APFSInfo{
		ContainerRef:        plistString(matched, "ContainerReference"),
		ContainerSizeBytes:  cSize,
		ContainerSizeHuman:  formatBytes(cSize),
		ContainerFreeBytes:  cFree,
		ContainerFreeHuman:  formatBytes(cFree),
		SiblingVolumesBytes: siblingBytes,
		SiblingVolumesHuman: formatBytes(siblingBytes),
		Volumes:             apfsVols,
	}, nil
}

func parseAPFSSnapshots(data []byte) ([]string, error) {
	val, err := parsePlist(data)
	if err != nil {
		return nil, err
	}
	root, ok := val.(map[string]any)
	if !ok {
		return nil, nil
	}
	rawSnaps, ok := root["Snapshots"].([]any)
	if !ok {
		return nil, nil
	}
	var names []string
	for _, item := range rawSnaps {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name := plistString(m, "SnapshotName"); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

func parseTmutilSnapshots(out string) []string {
	var names []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasSuffix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "com.apple.") || strings.Contains(line, ".local") {
			names = append(names, line)
		}
	}
	return names
}

func parseHumanSize(text string) int64 {
	cleaned := strings.TrimSpace(strings.SplitN(text, "(", 2)[0])
	if cleaned == "" {
		return 0
	}
	i := 0
	for i < len(cleaned) && ((cleaned[i] >= '0' && cleaned[i] <= '9') || cleaned[i] == '.') {
		i++
	}
	if i == 0 {
		return 0
	}
	num, err := strconv.ParseFloat(cleaned[:i], 64)
	if err != nil {
		return 0
	}
	unit := strings.ToUpper(strings.TrimSpace(cleaned[i:]))
	mults := map[string]float64{
		"": 1, "B": 1,
		"K": 1e3, "KB": 1e3,
		"M": 1e6, "MB": 1e6,
		"G": 1e9, "GB": 1e9,
		"T": 1e12, "TB": 1e12,
		"P": 1e15, "PB": 1e15,
		"KIB": 1024, "MIB": 1024 * 1024,
		"GIB": 1024 * 1024 * 1024, "TIB": 1024 * 1024 * 1024 * 1024,
	}
	mult, ok := mults[unit]
	if !ok {
		mult = 1
	}
	return int64(num * mult)
}

func parseDockerDF(out string) ([]DockerRow, error) {
	var rows []DockerRow
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return nil, err
		}
		strField := func(k, def string) string {
			if v, ok := obj[k]; ok {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
			return def
		}
		sizeStr := strField("Size", "0B")
		reclaimStr := strField("Reclaimable", "0B")
		rows = append(rows, DockerRow{
			Type:             strField("Type", "Unknown"),
			TotalCount:       strField("TotalCount", "0"),
			Active:           strField("Active", "0"),
			SizeStr:          sizeStr,
			SizeBytes:        parseHumanSize(sizeStr),
			ReclaimableStr:   reclaimStr,
			ReclaimableBytes: parseHumanSize(reclaimStr),
		})
	}
	return rows, nil
}

type linuxMount struct {
	Device     string
	MountPoint string
	FSType     string
}

var linuxDiskFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "btrfs": true, "bcachefs": true, "xfs": true,
	"zfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true,
	"fuseblk": true, "apfs": true, "hfsplus": true, "nfs": true, "nfs4": true,
	"cifs": true, "smb3": true,
}

func decodeMountEscapes(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseLinuxMounts(content string) []linuxMount {
	var out []linuxMount
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		dev := fields[0]
		mp := decodeMountEscapes(fields[1])
		fstype := fields[2]
		if seen[mp] {
			continue
		}
		if mp != "/" && !linuxDiskFSTypes[fstype] {
			continue
		}
		skip := false
		for _, pfx := range []string{"/snap", "/sys", "/proc", "/dev", "/run"} {
			if pfx == "/run" && isWithin(mp, "/run/media") && mp != "/run/media" {
				continue
			}
			if isWithin(mp, pfx) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		seen[mp] = true
		out = append(out, linuxMount{Device: dev, MountPoint: mp, FSType: fstype})
	}
	return out
}

func runCommandBytes(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.Output()
}

func collectDiskutilInfo(path string, notes *[]string) map[string]any {
	out, err := runCommandBytes(15*time.Second, "diskutil", "info", "-plist", path)
	if err != nil || len(out) == 0 {
		if err != nil && notes != nil {
			*notes = append(*notes, fmt.Sprintf("diskutil info skipped for %s: %v", path, err))
		}
		return nil
	}
	m, err := parseDiskutilInfo(out)
	if err != nil {
		if notes != nil {
			*notes = append(*notes, fmt.Sprintf("failed parsing diskutil info for %s: %v", path, err))
		}
		return nil
	}
	return m
}

func collectSnapshots(mountOrStat string, isBoot bool, notes *[]string) ([]string, []string, []string) {
	seen := map[string]bool{}
	var all []string
	addSnap := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			all = append(all, name)
		}
	}

	if out, err := runCommandBytes(15*time.Second, "diskutil", "apfs", "listSnapshots", "-plist", mountOrStat); err == nil && len(out) > 0 {
		if snaps, err := parseAPFSSnapshots(out); err == nil {
			for _, s := range snaps {
				addSnap(s)
			}
		} else if notes != nil {
			*notes = append(*notes, fmt.Sprintf("failed parsing APFS snapshots: %v", err))
		}
	} else if err != nil && notes != nil {
		*notes = append(*notes, fmt.Sprintf("diskutil listSnapshots skipped: %v", err))
	}

	if isBoot || mountOrStat != "" {
		tmTarget := mountOrStat
		if isBoot {
			tmTarget = "/"
		}
		if out, err := runCommandBytes(15*time.Second, "tmutil", "listlocalsnapshots", tmTarget); err == nil && len(out) > 0 {
			for _, s := range parseTmutilSnapshots(string(out)) {
				addSnap(s)
			}
		} else if err != nil && notes != nil {
			*notes = append(*notes, fmt.Sprintf("tmutil listlocalsnapshots skipped: %v", err))
		}
	}

	var tmSnaps, osSnaps []string
	for _, s := range all {
		if strings.HasPrefix(s, "com.apple.TimeMachine.") {
			tmSnaps = append(tmSnaps, s)
		} else if strings.HasPrefix(s, "com.apple.os.update-") {
			osSnaps = append(osSnaps, s)
		}
	}
	return all, tmSnaps, osSnaps
}

func collectAPFSInfo(target *TargetSpec, deviceID string, notes *[]string) *APFSInfo {
	out, err := runCommandBytes(15*time.Second, "diskutil", "apfs", "list", "-plist")
	if err != nil || len(out) == 0 {
		if err != nil && notes != nil {
			*notes = append(*notes, fmt.Sprintf("diskutil apfs list skipped: %v", err))
		}
		return nil
	}
	info, err := parseAPFSList(out, deviceID, target.Kind == "boot")
	if err != nil {
		if notes != nil {
			*notes = append(*notes, fmt.Sprintf("failed parsing APFS container list: %v", err))
		}
		return nil
	}
	if info == nil {
		return nil
	}
	snapPath := target.StatPath
	if target.Kind == "external" {
		snapPath = target.MountPoint
	}
	all, tm, osSnaps := collectSnapshots(snapPath, target.Kind == "boot", notes)
	info.Snapshots = all
	info.TimeMachineSnapshots = tm
	info.OSUpdateSnapshots = osSnaps
	return info
}

func collectDockerInfo(notes *[]string) []DockerRow {
	out, err := runCommandBytes(5*time.Second, "docker", "system", "df", "--format", "{{json .}}")
	if err != nil || len(out) == 0 {
		if err != nil && notes != nil {
			*notes = append(*notes, fmt.Sprintf("docker system df unavailable: %v", err))
		}
		return nil
	}
	rows, err := parseDockerDF(string(out))
	if err != nil {
		if notes != nil {
			*notes = append(*notes, fmt.Sprintf("failed parsing docker system df: %v", err))
		}
		return nil
	}
	return rows
}

func collectMacOSVersion(notes *[]string) string {
	out, err := runCommandBytes(5*time.Second, "sw_vers", "-productVersion")
	if err != nil {
		if notes != nil {
			*notes = append(*notes, fmt.Sprintf("sw_vers skipped: %v", err))
		}
		return ""
	}
	return strings.TrimSpace(string(out))
}
