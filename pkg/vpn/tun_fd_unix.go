//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package vpn

import "golang.org/x/sys/unix"

func prepareTunFD(fd int) error {
	// Set this before os.NewFile so the runtime recognizes the nonblocking FD
	// and registers it with its poller. Close can then wake blocked operations.
	return unix.SetNonblock(fd, true)
}

func closeTunFD(fd int) {
	_ = unix.Close(fd)
}
