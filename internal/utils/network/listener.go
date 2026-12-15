//go:build !windows
// +build !windows

package network

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

// listenWithBuffers creates a TCP listener with specified SO_RCVBUF and SO_SNDBUF sizes.
// It returns a net.Listener and an error if any.
func ListenWithBuffers(network, address string, rcvBufSize, sndBufSize, mss int, keepAlivePeriod time.Duration, dis_nodelay bool) (net.Listener, error) {
	// Options
	listenerCfg := &net.ListenConfig{
		Control: func(network, address string, s syscall.RawConn) error {
			if err := ReusePortControl(network, address, s); err != nil {
				return err
			}
			var sockErr error
			if ctrlErr := s.Control(func(fd uintptr) {
				if rcvBufSize > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBufSize)
				}
				if sndBufSize > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, sndBufSize)
				}
				if mss > 0 {
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss); err != nil {
						sockErr = fmt.Errorf("failed to set MSS: %v", err)
						return
					}
				}
				nodelayVal := 1
				if dis_nodelay {
					nodelayVal = 0
				}
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, nodelayVal)
			}); ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Interval: keepAlivePeriod, Count: 9, Idle: 0},
	}

	// Dial the TCP connection with a timeout
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	listener, err := listenerCfg.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}

	return listener, err
}
