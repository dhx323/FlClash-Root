//go:build linux && !android

package core

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func procStatUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Uid, true
}

func copySelinuxLabel(srcPath, dstPath string) {
	if srcPath == "" || dstPath == "" || srcPath == dstPath {
		return
	}
	var buf [256]byte
	n, err := unix.Lgetxattr(srcPath, "security.selinux", buf[:])
	if err != nil || n <= 0 || n > len(buf) {
		return
	}
	_ = unix.Lsetxattr(dstPath, "security.selinux", buf[:n], 0)
}
