package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
)

const windowsServiceName = "p2p-vpn"

type windowsService struct {
	run func(context.Context, func()) error
	err error
}

func runPlatformService(run func(context.Context, func()) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service: %w", err)
	}
	if !isService {
		return run(context.Background(), func() {})
	}
	handler := &windowsService{run: run}
	err = svc.Run(windowsServiceName, handler)
	return errors.Join(err, handler.err)
}

func (s *windowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	status := svc.Status{State: svc.StartPending, WaitHint: 10000, CheckPoint: 1}
	changes <- status
	go func() {
		done <- s.run(ctx, func() { ready <- struct{}{} })
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ready:
			if status.State == svc.StartPending {
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- status
			}
		case request, ok := <-requests:
			if !ok {
				cancel()
				requests = nil
				status = svc.Status{State: svc.StopPending, WaitHint: 10000, CheckPoint: 1}
				changes <- status
				continue
			}
			switch request.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				if status.State != svc.StopPending {
					status = svc.Status{State: svc.StopPending, WaitHint: 10000, CheckPoint: 1}
					changes <- status
					// The API's single shutdown owner closes the node and HTTP listener.
					cancel()
				}
			}
		case <-ticker.C:
			if status.State == svc.StartPending || status.State == svc.StopPending {
				status.CheckPoint++
				changes <- status
			}
		case s.err = <-done:
			// svc.Run publishes Stopped with the returned service-specific exit code.
			if s.err != nil {
				return true, 1
			}
			return false, 0
		}
	}
}
