package vpn

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// FdTun owns a pollable packet descriptor. ReplaceFD keeps the adapter (and its
// native route callbacks) stable while swapping the underlying OS interface.
// Ownership of each supplied descriptor transfers even when adoption fails.
type FdTun struct {
	tunRoutes
	name string
	mu   sync.Mutex
	file *os.File
	// Every adopted os.File is a distinct generation, including reused FD numbers.
	closed bool
}

func NewFdTun(fd int, name string, handler RouteHandler) (*FdTun, error) {
	file, err := adoptTunFile(fd, name)
	if err != nil {
		return nil, err
	}
	return &FdTun{
		tunRoutes: tunRoutes{handler: handler},
		name:      name,
		file:      file,
	}, nil
}

func adoptTunFile(fd int, name string) (*os.File, error) {
	if fd < 0 {
		return nil, fmt.Errorf("invalid TUN descriptor %d", fd)
	}
	if err := prepareTunFD(fd); err != nil {
		closeTunFD(fd)
		return nil, fmt.Errorf("prepare TUN descriptor: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		closeTunFD(fd)
		return nil, fmt.Errorf("invalid TUN descriptor %d", fd)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("validate TUN descriptor: %w", err)
	}
	if info.Mode().IsRegular() || info.IsDir() {
		_ = file.Close()
		return nil, fmt.Errorf("TUN descriptor must be a pollable device, pipe, or socket")
	}
	// os.File must use the runtime poller so Close can interrupt pending I/O.
	if err := file.SetReadDeadline(time.Time{}); err != nil {
		file.Close()
		return nil, fmt.Errorf("TUN descriptor must support pollable I/O: %w", err)
	}
	return file, nil
}

func (t *FdTun) Name() string {
	return t.name
}

func (t *FdTun) ReplaceFD(fd int) error {
	// No state lock is held during descriptor validation or closing. Concurrent
	// replacements linearize at the single generation swap below.
	file, err := adoptTunFile(fd, t.name)
	if err != nil {
		return err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		file.Close()
		return io.ErrClosedPipe
	}
	old := t.file
	t.file = file
	t.mu.Unlock()
	// Closing wakes old-generation reads, which retry using the new descriptor.
	return old.Close()
}

func (t *FdTun) Read(p []byte) (int, error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return 0, io.EOF
		}
		file := t.file
		t.mu.Unlock()

		n, err := file.Read(p)
		t.mu.Lock()
		closed, replaced := t.closed, t.file != file
		t.mu.Unlock()
		if closed {
			return 0, io.EOF
		}
		if err != nil && replaced {
			continue
		}
		return n, err
	}
}

func (t *FdTun) Write(p []byte) (int, error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		file := t.file
		t.mu.Unlock()

		n, err := file.Write(p)
		t.mu.Lock()
		closed, replaced := t.closed, t.file != file
		t.mu.Unlock()
		if closed {
			return n, io.ErrClosedPipe
		}
		if n == 0 && err != nil && replaced {
			continue
		}
		return n, err
	}
}

func (t *FdTun) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	file := t.file
	t.file = nil
	t.mu.Unlock()
	return file.Close()
}
