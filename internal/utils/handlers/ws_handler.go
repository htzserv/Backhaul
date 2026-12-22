package handlers

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/internal/web"
	"github.com/sirupsen/logrus"
)

// WSConnectionHandler handles bidirectional data transfer between a WebSocket and a TCP connection
func WSConnectionHandler(ctx context.Context, wsConn *websocket.Conn, tcpConn net.Conn, logger *logrus.Logger, usage *web.Usage, remotePort int, sniffer bool) {
	stopWatch := context.AfterFunc(ctx, func() {
		_ = wsConn.Close()
		_ = tcpConn.Close()
	})
	defer stopWatch()

	done := make(chan struct{})
	go func() {
		defer close(done)
		transferWebSocketToTCP(ctx, wsConn, tcpConn, logger, usage, remotePort, sniffer)
	}()

	transferTCPToWebSocket(ctx, tcpConn, wsConn, logger, usage, remotePort, sniffer)
	<-done
}

func transferWebSocketToTCP(ctx context.Context, wsConn *websocket.Conn, tcpConn net.Conn, logger *logrus.Logger, usage *web.Usage, remotePort int, sniffer bool) {
	bufPtr := copyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer copyBufPool.Put(bufPtr)

	for {
		messageType, reader, err := wsConn.NextReader()
		if err != nil {
			if errors.Is(err, websocket.ErrCloseSent) || errors.Is(err, io.EOF) {
				logger.Trace("WebSocket reader stream closed or EOF received")
			} else {
				logger.Trace("unable to read from the WebSocket connection: ", err)
			}
			_ = wsConn.Close()
			_ = tcpConn.Close()
			return
		}

		if messageType != websocket.TextMessage && messageType != websocket.BinaryMessage {
			_, _ = io.CopyBuffer(io.Discard, reader, buf)
			continue
		}

		for {
			n, rerr := reader.Read(buf)
			if n > 0 {
				if lim := globalLimiter.Load(); lim != nil {
					if err := lim.wait(ctx, n); err != nil {
						_ = wsConn.Close()
						_ = tcpConn.Close()
						return
					}
				}
				totalWritten := 0
				for totalWritten < n {
					w, werr := tcpConn.Write(buf[totalWritten:n])
					if werr != nil {
						logger.Trace("unable to write to the TCP connection: ", werr)
						_ = wsConn.Close()
						_ = tcpConn.Close()
						return
					}
					totalWritten += w
				}
				if logger.IsLevelEnabled(logrus.TraceLevel) {
					logger.Tracef("transferred data from WebSocket to TCP: %d bytes", totalWritten)
				}
				if sniffer && usage != nil {
					usage.AddOrUpdatePort(remotePort, uint64(totalWritten))
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				logger.Trace("unable to read from the WebSocket stream: ", rerr)
				_ = wsConn.Close()
				_ = tcpConn.Close()
				return
			}
		}
	}
}

func transferTCPToWebSocket(ctx context.Context, tcpConn net.Conn, wsConn *websocket.Conn, logger *logrus.Logger, usage *web.Usage, remotePort int, sniffer bool) {
	bufPtr := copyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer copyBufPool.Put(bufPtr)

	for {
		n, err := tcpConn.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				logger.Trace("TCP reader stream closed or EOF received")
			} else {
				logger.Trace("unable to read from the TCP connection: ", err)
			}
			_ = tcpConn.Close()
			_ = wsConn.Close()
			return
		}

		if lim := globalLimiter.Load(); lim != nil {
			if err := lim.wait(ctx, n); err != nil {
				_ = tcpConn.Close()
				_ = wsConn.Close()
				return
			}
		}

		err = wsConn.WriteMessage(websocket.BinaryMessage, buf[:n])
		if err != nil {
			if errors.Is(err, websocket.ErrCloseSent) || errors.Is(err, io.EOF) {
				logger.Trace("WebSocket writer stream closed or EOF received")
			} else {
				logger.Trace("unable to write to the WebSocket connection: ", err)
			}
			_ = tcpConn.Close()
			_ = wsConn.Close()
			return
		}

		logger.Tracef("transferred data from TCP to WebSocket: %d bytes", n)
		if sniffer && usage != nil {
			usage.AddOrUpdatePort(remotePort, uint64(n))
		}
	}
}
