//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package vpn

import "os"

func prepareTunFD(fd int) error {
	// The runtime adopts native handles on these platforms; adoptTunFile checks
	// validity and rejects handles whose pending reads cannot be interrupted.
	return nil
}

func closeTunFD(fd int) {
	if file := os.NewFile(uintptr(fd), "rejected-tun"); file != nil {
		_ = file.Close()
	}
}
