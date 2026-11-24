//go:build (darwin && !ios) || windows

package vpn

import (
	"fmt"
	"os/exec"
	"strings"
)

func desktopCommand(name string, args ...string) ([]byte, error) {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}
