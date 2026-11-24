//go:build !windows

package main

import "context"

func runPlatformService(run func(context.Context, func()) error) error {
	return run(context.Background(), func() {})
}
