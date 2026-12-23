package vpn

import (
	"context"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
)

const (
	handshakeTimeout   = 15 * time.Second
	tunnelWriteTimeout = 10 * time.Second
)

// A NewStream context only bounds opening the stream. Established stream I/O
// needs explicit cancellation, including readers no longer in activeStreams.
func cancelStreamOnDone(ctx context.Context, stream network.Stream) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = stream.Reset()
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func boundHandshake(ctx context.Context, stream network.Stream) (func(), error) {
	deadline := time.Now().Add(handshakeTimeout)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	if err := stream.SetDeadline(deadline); err != nil {
		_ = stream.Reset()
		return nil, err
	}
	return cancelStreamOnDone(ctx, stream), nil
}

// The deadline covers the complete frame, not each individual socket write.
func writeTunnelFrame(stream network.Stream, packet, dataKey []byte, txBytes *uint64) error {
	if err := stream.SetWriteDeadline(time.Now().Add(tunnelWriteTimeout)); err != nil {
		return err
	}
	return writeFrame(stream, packet, dataKey, txBytes)
}
