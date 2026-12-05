//go:build linux && !android

package core

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"core/platform"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/constant"
)

const androidPackagesListPath = "/data/system/packages.list"

type androidPackageTable struct {
	mu      sync.RWMutex
	modTime time.Time
	checked time.Time
	byAppID map[uint32]string
}

var rootPackageTable androidPackageTable

func init() {
	if isAndroidRootEnvironment() {
		installAndroidRootProcessResolver(androidPackagesListPath)
	}
}

func isAndroidRootEnvironment() bool {
	if os.Getenv("FLCLASH_ANDROID_ROOT") == "1" {
		return true
	}
	_, err := os.Stat(androidPackagesListPath)
	return err == nil
}

func installAndroidRootProcessResolver(packagesListPath string) {
	process.DefaultPackageNameResolver = func(metadata *constant.Metadata) (string, error) {
		if metadata == nil || metadata.RawSrcAddr == nil || metadata.RawDstAddr == nil {
			return "", process.ErrInvalidNetwork
		}
		uid := platform.QuerySocketUidFromProcFs(metadata.RawSrcAddr, metadata.RawDstAddr)
		if uid < 0 {
			// Fallback to mihomo's standard Linux netlink INET_DIAG lookup when available.
			return "", process.ErrNotFound
		}
		u32 := uint32(uid)
		metadata.Uid = u32
		if pkg := rootPackageTable.lookupUID(packagesListPath, u32); pkg != "" {
			return pkg, nil
		}
		if name := androidProcessNameByUID(u32); name != "" {
			return name, nil
		}
		return "uid:" + strconv.FormatUint(uint64(u32), 10), nil
	}
}

func (t *androidPackageTable) lookupUID(path string, uid uint32) string {
	t.refreshIfNeeded(path)
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.byAppID) == 0 {
		return ""
	}
	if pkg, ok := t.byAppID[uid]; ok {
		return pkg
	}
	appID := uid % 100000
	return t.byAppID[appID]
}

func (t *androidPackageTable) refreshIfNeeded(path string) {
	now := time.Now()
	t.mu.RLock()
	recentlyChecked := !t.checked.IsZero() && now.Sub(t.checked) < 2*time.Second
	lastMod := t.modTime
	t.mu.RUnlock()
	if recentlyChecked {
		return
	}

	info, err := os.Stat(path)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.checked = now
	if info.ModTime().Equal(lastMod) && len(t.byAppID) > 0 {
		return
	}
	parsed, err := parsePackagesList(path)
	if err != nil {
		return
	}
	t.byAppID = parsed
	t.modTime = info.ModTime()
}

func parsePackagesList(path string) (map[uint32]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	table := make(map[uint32]string, 256)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		pkg := fields[0]
		uid64, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		uid := uint32(uid64)
		// Keep the first package for sharedUserId entries deterministically.
		if _, exists := table[uid]; !exists {
			table[uid] = pkg
		}
	}
	return table, scanner.Err()
}

func androidProcessNameByUID(uid uint32) string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if statUid, ok := procEntryUID(info); !ok || statUid != uid {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", name, "cmdline"))
		if err == nil {
			if idx := bytes.IndexByte(cmdline, 0); idx >= 0 {
				cmdline = cmdline[:idx]
			}
			cmd := strings.TrimSpace(string(cmdline))
			if cmd != "" {
				return filepath.Base(cmd)
			}
		}
		if exe, err := os.Readlink(filepath.Join("/proc", name, "exe")); err == nil && exe != "" {
			return filepath.Base(exe)
		}
	}
	return ""
}

func procEntryUID(info os.FileInfo) (uint32, bool) {
	// Avoid importing syscall directly here by reading /proc/<pid>/status when needed,
	// or using os.FileInfo.Sys() via a standard platform helper.
	type uidStat interface {
		Uid() uint32
	}
	_ = net.IPv4zero
	return procStatUID(info)
}
