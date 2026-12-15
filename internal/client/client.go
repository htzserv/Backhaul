package client

import (
	"context"
	"strconv"
	"net"
	"net/http"
	_ "net/http/pprof"
	"time"

	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/client/transport"
	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/network"

	"github.com/sirupsen/logrus"
)

type Client struct {
	config *config.ClientConfig
	ctx    context.Context
	cancel context.CancelFunc
	logger *logrus.Logger
}

func NewClient(cfg *config.ClientConfig, parentCtx context.Context) *Client {
	ctx, cancel := context.WithCancel(parentCtx)
	return &Client{
		config: cfg,
		ctx:    ctx,
		cancel: cancel,
		logger: utils.NewLogger(cfg.LogLevel),
	}
}

func (c *Client) Start() {
	if c.config.PPROF {
		go func() {
			pprofSrv := &http.Server{Addr: "127.0.0.1:6061", Handler: nil, ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-c.ctx.Done()
				_ = pprofSrv.Close()
			}()
			c.logger.Info("pprof started at 127.0.0.1:6061")
			if err := pprofSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				c.logger.Warnf("pprof server error: %v", err)
			}
		}()
	}

	c.logger.Infof("client with remote address %s started successfully", c.config.RemoteAddr)

	if c.config.GameMode {
		rh, rp, _ := net.SplitHostPort(c.config.RemoteAddr)
		gBase := c.config.GameBasePort
		if gBase <= 0 {
			p, _ := strconv.Atoi(rp)
			gBase = p + 10
		}
		go network.StartGameModeClient(c.ctx, network.GameModeConfig{
			Token:      c.config.Token,
			RemoteHost: rh,
			BasePort:   gBase,
			Copies:     c.config.GameCopies,
			Ports:      c.config.GamePorts,
		}, c.logger)
	}

	switch c.config.Transport {
	case config.TCP:
		tcpConfig := &transport.TcpConfig{
			RemoteAddr:     c.config.RemoteAddr,
			Nodelay:        c.config.Nodelay,
			KeepAlive:      time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:  time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:    time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:   c.config.ConnectionPool,
			Token:          c.config.Token,
			Sniffer:        c.config.Sniffer,
			WebPort:        c.config.WebPort,
			SnifferLog:     c.config.SnifferLog,
			AggressivePool: c.config.AggressivePool,
			MSS:            c.config.MSS,
			SO_RCVBUF:      c.config.SO_RCVBUF,
			SO_SNDBUF:      c.config.SO_SNDBUF,
		}
		tcpClient := transport.NewTCPClient(c.ctx, tcpConfig, c.logger)
		go tcpClient.Start()

	case config.TCPMUX:
		tcpMuxConfig := &transport.TcpMuxConfig{
			RemoteAddr:       c.config.RemoteAddr,
			Nodelay:          c.config.Nodelay,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			Token:            c.config.Token,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			Sniffer:          c.config.Sniffer,
			WebPort:          c.config.WebPort,
			SnifferLog:       c.config.SnifferLog,
			AggressivePool:   c.config.AggressivePool,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
		}
		tcpMuxClient := transport.NewMuxClient(c.ctx, tcpMuxConfig, c.logger)
		go tcpMuxClient.Start()

	case config.TLS, config.TLSMUX:
		tlsCfg := &transport.TlsClientConfig{
			RemoteAddr:       c.config.RemoteAddr,
			EdgeIP:           c.config.EdgeIP,
			SNI:              c.config.SNI,
			UTLSFingerprint:  c.config.UTLSFingerprint,
			TLSFragment:      c.config.TLSFragment,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Nodelay:          c.config.Nodelay,
			Sniffer:          c.config.Sniffer,
			Mux:              c.config.Transport == config.TLSMUX,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			AggressivePool:   c.config.AggressivePool,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
		}
		tlsClient := transport.NewTLSClient(c.ctx, tlsCfg, c.logger)
		go tlsClient.Start()

	case config.WS, config.WSS:
		WsConfig := &transport.WsConfig{
			RemoteAddr:      c.config.RemoteAddr,
			Nodelay:         c.config.Nodelay,
			KeepAlive:       time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:   time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:     time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:    c.config.ConnectionPool,
			Token:           c.config.Token,
			Sniffer:         c.config.Sniffer,
			WebPort:         c.config.WebPort,
			SnifferLog:      c.config.SnifferLog,
			Mode:            c.config.Transport,
			AggressivePool:  c.config.AggressivePool,
			EdgeIP:          c.config.EdgeIP,
			SNI:             c.config.SNI,
			UTLSFingerprint: c.config.UTLSFingerprint,
			TLSFragment:     c.config.TLSFragment,
		}
		WsClient := transport.NewWSClient(c.ctx, WsConfig, c.logger)
		go WsClient.Start()

	case config.WSMUX, config.WSSMUX:
		wsMuxConfig := &transport.WsMuxConfig{
			RemoteAddr:       c.config.RemoteAddr,
			Nodelay:          c.config.Nodelay,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			Token:            c.config.Token,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			Sniffer:          c.config.Sniffer,
			WebPort:          c.config.WebPort,
			SnifferLog:       c.config.SnifferLog,
			Mode:             c.config.Transport,
			AggressivePool:   c.config.AggressivePool,
			EdgeIP:           c.config.EdgeIP,
			SNI:              c.config.SNI,
			UTLSFingerprint:  c.config.UTLSFingerprint,
			TLSFragment:      c.config.TLSFragment,
		}
		wsMuxClient := transport.NewWSMuxClient(c.ctx, wsMuxConfig, c.logger)
		go wsMuxClient.Start()

	case config.UDP:
		udpConfig := &transport.UdpConfig{
			RemoteAddr:     c.config.RemoteAddr,
			RetryInterval:  time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:    time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:   c.config.ConnectionPool,
			Token:          c.config.Token,
			Sniffer:        c.config.Sniffer,
			WebPort:        c.config.WebPort,
			SnifferLog:     c.config.SnifferLog,
			AggressivePool: c.config.AggressivePool,
		}
		udpClient := transport.NewUDPClient(c.ctx, udpConfig, c.logger)
		go udpClient.Start()

	case config.KCP, config.KCPMUX:
		kcpCfg := &transport.KcpClientConfig{
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			Sniffer:          c.config.Sniffer,
			AggressivePool:   c.config.AggressivePool,
			Mux:              c.config.Transport == config.KCPMUX,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
			MSS:              c.config.MSS,
			KCP: network.KCPParams{
				Mode:        c.config.KCPMode,
				Key:         c.config.KCPKey,
				Crypt:       c.config.KCPCrypt,
				DataShard:   c.config.KCPDataShard,
				ParityShard: c.config.KCPParityShard,
				MTU:         c.config.KCPMTU,
				SndWnd:      c.config.KCPSndWnd,
				RcvWnd:      c.config.KCPRcvWnd,
				NoDelay:     c.config.KCPNoDelay,
				Interval:    c.config.KCPInterval,
				Resend:      c.config.KCPResend,
				NC:          c.config.KCPNC,
				AckNoDelay:  c.config.KCPAcksNoDelay,
				DSCP:        c.config.KCPDSCP,
				SO_RCVBUF:       c.config.SO_RCVBUF,
				SO_SNDBUF:       c.config.SO_SNDBUF,
				PortHopRange:    c.config.PortHopRange,
				PortHopInterval: c.config.PortHopInterval,
			},
		}
		kcpClient := transport.NewKCPClient(c.ctx, kcpCfg, c.logger)
		go kcpClient.Start()

	case config.XHTTP, config.XHTTPS, config.XHTTPMUX, config.XHTTPSMUX:
		xhttpCfg := &transport.XhttpClientConfig{
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Nodelay:          c.config.Nodelay,
			Sniffer:          c.config.Sniffer,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			Mode:             c.config.Transport,
			AggressivePool:   c.config.AggressivePool,
			EdgeIP:           c.config.EdgeIP,
			SNI:              c.config.SNI,
			UTLSFingerprint:  c.config.UTLSFingerprint,
			TLSFragment:      c.config.TLSFragment,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			XHTTPPath:        c.config.XHTTPPath,
			XHTTPHost:        c.config.XHTTPHost,
			XHTTPMode:        c.config.XHTTPMode,
		}
		xhttpClient := transport.NewXHTTPClient(c.ctx, xhttpCfg, c.logger)
		go xhttpClient.Start()


	case config.OBFS, config.OBFSMUX:
		isMux := c.config.Transport == config.OBFSMUX
		label := "OBFS"
		if isMux {
			label = "OBFSMUX"
		}
		obfsClient := transport.NewStreamClient(c.ctx, &transport.StreamClientConfig{
			Label:            label,
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Sniffer:          c.config.Sniffer,
			Mux:              isMux,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			AggressivePool:   c.config.AggressivePool,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
			DialFn: func(ctx context.Context, isControl bool) (net.Conn, error) {
				dialAddr := c.config.RemoteAddr
				if c.config.EdgeIP != "" {
					if _, port, err := net.SplitHostPort(c.config.RemoteAddr); err == nil {
						dialAddr = net.JoinHostPort(network.PickEdgeIP(c.config.EdgeIP), port)
					}
				}
				nodelay := c.config.Nodelay
				rcv, snd, mss := c.config.SO_RCVBUF, c.config.SO_SNDBUF, c.config.MSS
				if isControl {
					nodelay = true
					rcv, snd, mss = 0, 0, 0
				}
				rawConn, err := network.TcpDialer(ctx, dialAddr, "", time.Duration(c.config.DialTimeout)*time.Second, time.Duration(c.config.Keepalive)*time.Second, nodelay, 2, rcv, snd, mss)
				if err != nil {
					return nil, err
				}
				return network.WrapObfsClient(rawConn, c.config.Token, c.config.ObfsPadMax), nil
			},
		}, c.logger)
		go obfsClient.Start()

	case config.REALITY, config.REALITYMUX:
		isMux := c.config.Transport == config.REALITYMUX
		label := "REALITY"
		if isMux {
			label = "REALITYMUX"
		}
		realityClient := transport.NewStreamClient(c.ctx, &transport.StreamClientConfig{
			Label:            label,
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Sniffer:          c.config.Sniffer,
			Mux:              isMux,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			AggressivePool:   c.config.AggressivePool,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
			DialFn: func(ctx context.Context, isControl bool) (net.Conn, error) {
				dialAddr := c.config.RemoteAddr
				if c.config.EdgeIP != "" {
					if _, port, err := net.SplitHostPort(c.config.RemoteAddr); err == nil {
						dialAddr = net.JoinHostPort(network.PickEdgeIP(c.config.EdgeIP), port)
					}
				}
				nodelay := c.config.Nodelay
				rcv, snd, mss := c.config.SO_RCVBUF, c.config.SO_SNDBUF, c.config.MSS
				if isControl {
					nodelay = true
					rcv, snd, mss = 0, 0, 0
				}
				dialTO := time.Duration(c.config.DialTimeout) * time.Second
				maxAttempts := 1
				if c.config.TLSFragment {
					maxAttempts = 2
				}
				var lastErr error
				for attempt := 0; attempt < maxAttempts; attempt++ {
					rawConn, err := network.TcpDialer(ctx, dialAddr, "", dialTO, time.Duration(c.config.Keepalive)*time.Second, nodelay, 2, rcv, snd, mss)
					if err != nil {
						return nil, err
					}
					hsTO := dialTO
					if attempt == 0 && maxAttempts > 1 && hsTO > 3*time.Second {
						hsTO = 3 * time.Second
					}
					hsCtx, cancel := context.WithTimeout(ctx, hsTO)
					conn, err := network.DialReality(hsCtx, rawConn, network.RealityClientConfig{
						SNI:         c.config.SNI,
						Fingerprint: c.config.UTLSFingerprint,
						Secret:      c.config.RealitySecret,
						ShortID:     c.config.RealityShortID,
						Fragment:    c.config.TLSFragment,
					})
					cancel()
					if err == nil {
						return conn, nil
					}
					lastErr = err
					if ctx.Err() != nil {
						return nil, err
					}
				}
				return nil, lastErr
			},
		}, c.logger)
		go realityClient.Start()

	case config.GRPC, config.GRPCMUX:
		isMux := c.config.Transport == config.GRPCMUX
		label := "GRPC"
		if isMux {
			label = "GRPCMUX"
		}
		grpcDialer := network.NewGRPCClient(network.GRPCClientConfig{
			RemoteAddr:      c.config.RemoteAddr,
			EdgeIP:          c.config.EdgeIP,
			SNI:             c.config.SNI,
			Authority:       c.config.GRPCAuthority,
			ServiceName:     c.config.GRPCServiceName,
			Token:           c.config.Token,
			UTLSFingerprint: c.config.UTLSFingerprint,
			TLSFragment:     c.config.TLSFragment,
			DialTimeout:     time.Duration(c.config.DialTimeout) * time.Second,
			KeepAlive:       time.Duration(c.config.Keepalive) * time.Second,
			Nodelay:         c.config.Nodelay,
			SO_RCVBUF:       c.config.SO_RCVBUF,
			SO_SNDBUF:       c.config.SO_SNDBUF,
			MSS:             c.config.MSS,
		})
		go func() {
			<-c.ctx.Done()
			grpcDialer.CloseIdleConnections()
		}()
		grpcClient := transport.NewStreamClient(c.ctx, &transport.StreamClientConfig{
			Label:            label,
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Sniffer:          c.config.Sniffer,
			Mux:              isMux,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			AggressivePool:   c.config.AggressivePool,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
			DialFn: func(ctx context.Context, isControl bool) (net.Conn, error) {
				return grpcDialer.Dial(ctx)
			},
		}, c.logger)
		go grpcClient.Start()

	case config.QUIC, config.QUICMUX:
		isMux := c.config.Transport == config.QUICMUX
		label := "QUIC"
		if isMux {
			label = "QUICMUX"
		}
		quicDialer := network.NewQUICClient(network.QUICClientConfig{
			RemoteAddr:      c.config.RemoteAddr,
			EdgeIP:          c.config.EdgeIP,
			SNI:             c.config.SNI,
			Token:           c.config.Token,
			PortHopRange:    c.config.PortHopRange,
			PortHopInterval: c.config.PortHopInterval,
			DialTimeout:     time.Duration(c.config.DialTimeout) * time.Second,
		})
		go func() {
			<-c.ctx.Done()
			quicDialer.Close()
		}()
		quicClient := transport.NewStreamClient(c.ctx, &transport.StreamClientConfig{
			Label:            label,
			RemoteAddr:       c.config.RemoteAddr,
			Token:            c.config.Token,
			SnifferLog:       c.config.SnifferLog,
			Sniffer:          c.config.Sniffer,
			Mux:              isMux,
			KeepAlive:        time.Duration(c.config.Keepalive) * time.Second,
			RetryInterval:    time.Duration(c.config.RetryInterval) * time.Second,
			DialTimeOut:      time.Duration(c.config.DialTimeout) * time.Second,
			ConnPoolSize:     c.config.ConnectionPool,
			WebPort:          c.config.WebPort,
			AggressivePool:   c.config.AggressivePool,
			MuxVersion:       c.config.MuxVersion,
			MaxFrameSize:     c.config.MaxFrameSize,
			MaxReceiveBuffer: c.config.MaxReceiveBuffer,
			MaxStreamBuffer:  c.config.MaxStreamBuffer,
			MSS:              c.config.MSS,
			SO_RCVBUF:        c.config.SO_RCVBUF,
			SO_SNDBUF:        c.config.SO_SNDBUF,
			DialFn: func(ctx context.Context, isControl bool) (net.Conn, error) {
				return quicDialer.Dial(ctx)
			},
		}, c.logger)
		go quicClient.Start()

	case config.FAILOVER:
		go c.startFailover()

	default:
		c.logger.Errorf("invalid transport type: %s", c.config.Transport)
		return
	}

	<-c.ctx.Done()
	c.logger.Info("all workers stopped successfully")
}

func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
}
