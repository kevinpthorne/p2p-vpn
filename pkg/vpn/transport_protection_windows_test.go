//go:build windows

package vpn

import (
	"encoding/binary"
	"testing"
)

func TestWindowsIPv4InterfaceOption(t *testing.T) {
	for _, index := range []uint32{1, 7, 256, 0x12345678} {
		option := windowsIPv4InterfaceOption(index)
		var bytes [4]byte
		binary.NativeEndian.PutUint32(bytes[:], uint32(option))
		if got := binary.BigEndian.Uint32(bytes[:]); got != index {
			t.Fatalf("IP_UNICAST_IF DWORD bytes encode interface %d, want %d", got, index)
		}
	}
}
