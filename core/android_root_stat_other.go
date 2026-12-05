//go:build !linux || android

package core

func copySelinuxLabel(srcPath, dstPath string) {}
