//go:build linux && !android

package vpn

import (
	"errors"
	"testing"
)

func TestReadIPv4Forwarding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		readErr error
		enabled bool
		wantErr bool
	}{
		{"disabled", "0\n", nil, false, false},
		{"enabled", "1\n", nil, true, false},
		{"whitespace", " 1\n", nil, true, false},
		{"empty", "", nil, false, true},
		{"unexpected", "2\n", nil, false, true},
		{"unreadable", "", errors.New("permission denied"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enabled, supported, err := readIPv4Forwarding(func(string) ([]byte, error) {
				return []byte(tc.value), tc.readErr
			})
			if enabled != tc.enabled || !supported || (err != nil) != tc.wantErr {
				t.Fatalf("probe = (%v, %v, %v)", enabled, supported, err)
			}
		})
	}
}
