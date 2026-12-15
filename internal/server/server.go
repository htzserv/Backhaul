package server

import (
	"context"
	"net"
	"net/http"
	_ "net/http/pprof"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/server/transport"
	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/network"

	"github.com/sirupsen/logrus"
)

type Server struct {
	config   *config.ServerConfig
	ctx      context.Context
	cancel   context.CancelFunc
	logger   *logrus.Logger
	statusMu sync.RWMutex
	statusFn func() string
}

func (s *Server) setStatusFn(fn func() string) {
	s.statusMu.Lock()
	s.statusFn = fn
	s.statusMu.Unlock()
}

func (s *Server) IsConnected() bool {
	if s == nil {
		return false
	}
	s.statusMu.RLock()
	fn := s.statusFn
	s.statusMu.RUnlock()
	if fn == nil {
		return false
	}
	return strings.HasPrefix(fn(), "Connected")
}

func NewServer(cfg *config.ServerConfig, parentCtx context.Context) *Server {
	ctx, cancel := context.WithCancel(parentCtx)
	return &Server{
		config: cfg,
		ctx:    ctx,
		cancel: cancel,
		logger: utils.NewLogger(cfg.LogLevel),
	}
}

func (s *Server) Start() {
	if s.config.PPROF {
		go func() {
			pprofSrv := &http.Server{Addr: "127.0.0.1:6060", Handler: nil, ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-s.ctx.Done()
				_ = pprofSrv.Close()
			}()
			s.logger.Info("pprof started at 127.0.0.1:6060")
			if err := pprofSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				s.logger.Warnf("pprof server error: %v", err)
			}
		}()
	}

	if s.config.GameMode && len(s.config.GamePorts) > 0 {
		bh, bp, _ := net.SplitHostPort(s.config.BindAddr)
		gBase := s.config.GameBasePort
		if gBase <= 0 {
			p, _ := strconv.Atoi(bp)
			gBase = p + 10
		}
		go network.StartGameModeServer(s.ctx, network.GameModeConfig{
			Token:    s.config.Token,
			BindHost: bh,
			BasePort: gBase,
			Copies:   s.config.GameCopies,
			Ports:    s.config.GamePorts,
		}, s.logger)
	}

	switch s.config.Transport {
	case config.TCP:
		tcpConfig := &transport.TcpConfig{
			BindAddr:      s.config.BindAddr,
			Nodelay:       s.config.Nodelay,
			KeepAlive:     time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:     time.Duration(s.config.Heartbeat) * time.Second,
			Token:         s.config.Token,
			ChannelSize:   s.config.ChannelSize,
			Ports:         s.config.Ports,
			Sniffer:       s.config.Sniffer,
			WebPort:       s.config.WebPort,
			SnifferLog:    s.config.SnifferLog,
			AcceptUDP:     s.config.AcceptUDP,
			MSS:           s.config.MSS,
			SO_RCVBUF:     s.config.SO_RCVBUF,
			SO_SNDBUF:     s.config.SO_SNDBUF,
			ProxyProtocol: s.config.ProxyProtocol,
		}
		tcpServer := transport.NewTCPServer(s.ctx, tcpConfig, s.logger)
		s.setStatusFn(tcpServer.Status)
		go tcpServer.Start()

	case config.TCPMUX:
		tcpMuxConfig := &transport.TcpMuxConfig{
			BindAddr:         s.config.BindAddr,
			Nodelay:          s.config.Nodelay,
			KeepAlive:        time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			Token:            s.config.Token,
			ChannelSize:      s.config.ChannelSize,
			Ports:            s.config.Ports,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			Sniffer:          s.config.Sniffer,
			WebPort:          s.config.WebPort,
			SnifferLog:       s.config.SnifferLog,
			MSS:              s.config.MSS,
			SO_RCVBUF:        s.config.SO_RCVBUF,
			SO_SNDBUF:        s.config.SO_SNDBUF,
			ProxyProtocol:    s.config.ProxyProtocol,
		}
		tcpMuxServer := transport.NewTcpMuxServer(s.ctx, tcpMuxConfig, s.logger)
		s.setStatusFn(tcpMuxServer.Status)
		go tcpMuxServer.Start()

	case config.TLS, config.TLSMUX:
		tlsCfg := &transport.TlsServerConfig{
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			TLSCertFile:      s.config.TLSCertFile,
			TLSKeyFile:       s.config.TLSKeyFile,
			SNI:              s.config.SNI,
			Ports:            s.config.Ports,
			Nodelay:          s.config.Nodelay,
			Sniffer:          s.config.Sniffer,
			Mux:              s.config.Transport == config.TLSMUX,
			KeepAlive:        time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			MSS:              s.config.MSS,
			SO_RCVBUF:        s.config.SO_RCVBUF,
			SO_SNDBUF:        s.config.SO_SNDBUF,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			FallbackAddr:     s.config.FallbackAddr,
		}
		tlsServer := transport.NewTLSServer(s.ctx, tlsCfg, s.logger)
		s.setStatusFn(tlsServer.Status)
		go tlsServer.Start()

	case config.WS, config.WSS:
		wsConfig := &transport.WsConfig{
			BindAddr:    s.config.BindAddr,
			Nodelay:     s.config.Nodelay,
			KeepAlive:   time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:   time.Duration(s.config.Heartbeat) * time.Second,
			Token:       s.config.Token,
			ChannelSize: s.config.ChannelSize,
			Ports:       s.config.Ports,
			Sniffer:     s.config.Sniffer,
			WebPort:     s.config.WebPort,
			SnifferLog:  s.config.SnifferLog,
			Mode:        s.config.Transport,
			TLSCertFile: s.config.TLSCertFile,
			TLSKeyFile:  s.config.TLSKeyFile,
			SNI:         s.config.SNI,
		}
		wsServer := transport.NewWSServer(s.ctx, wsConfig, s.logger)
		s.setStatusFn(wsServer.Status)
		go wsServer.Start()

	case config.WSMUX, config.WSSMUX:
		wsMuxConfig := &transport.WsMuxConfig{
			BindAddr:         s.config.BindAddr,
			Nodelay:          s.config.Nodelay,
			KeepAlive:        time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			Token:            s.config.Token,
			ChannelSize:      s.config.ChannelSize,
			Ports:            s.config.Ports,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			Sniffer:          s.config.Sniffer,
			WebPort:          s.config.WebPort,
			SnifferLog:       s.config.SnifferLog,
			Mode:             s.config.Transport,
			TLSCertFile:      s.config.TLSCertFile,
			TLSKeyFile:       s.config.TLSKeyFile,
			SNI:              s.config.SNI,
			ProxyProtocol:    s.config.ProxyProtocol,
		}
		wsMuxServer := transport.NewWSMuxServer(s.ctx, wsMuxConfig, s.logger)
		s.setStatusFn(wsMuxServer.Status)
		go wsMuxServer.Start()

	case config.UDP:
		udpConfig := &transport.UdpConfig{
			BindAddr:    s.config.BindAddr,
			Heartbeat:   time.Duration(s.config.Heartbeat) * time.Second,
			Token:       s.config.Token,
			ChannelSize: s.config.ChannelSize,
			Ports:       s.config.Ports,
			Sniffer:     s.config.Sniffer,
			WebPort:     s.config.WebPort,
			SnifferLog:  s.config.SnifferLog,
		}
		udpServer := transport.NewUDPServer(s.ctx, udpConfig, s.logger)
		s.setStatusFn(udpServer.Status)
		go udpServer.Start()

	case config.KCP, config.KCPMUX:
		kcpCfg := &transport.KcpServerConfig{
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			Mux:              s.config.Transport == config.KCPMUX,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			WebPort:          s.config.WebPort,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			KCP: network.KCPParams{
				Mode:            s.config.KCPMode,
				Key:             s.config.KCPKey,
				Crypt:           s.config.KCPCrypt,
				DataShard:       s.config.KCPDataShard,
				ParityShard:     s.config.KCPParityShard,
				MTU:             s.config.KCPMTU,
				SndWnd:          s.config.KCPSndWnd,
				RcvWnd:          s.config.KCPRcvWnd,
				NoDelay:         s.config.KCPNoDelay,
				Interval:        s.config.KCPInterval,
				Resend:          s.config.KCPResend,
				NC:              s.config.KCPNC,
				AckNoDelay:      s.config.KCPAcksNoDelay,
				DSCP:            s.config.KCPDSCP,
				SO_RCVBUF:       s.config.SO_RCVBUF,
				SO_SNDBUF:       s.config.SO_SNDBUF,
				PortHopRange:    s.config.PortHopRange,
				PortHopInterval: s.config.PortHopInterval,
			},
		}
		kcpServer := transport.NewKCPServer(s.ctx, kcpCfg, s.logger)
		s.setStatusFn(kcpServer.Status)
		go kcpServer.Start()

	case config.XHTTP, config.XHTTPS, config.XHTTPMUX, config.XHTTPSMUX:
		xhttpCfg := &transport.XhttpServerConfig{
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			TLSCertFile:      s.config.TLSCertFile,
			TLSKeyFile:       s.config.TLSKeyFile,
			SNI:              s.config.SNI,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			KeepAlive:        time.Duration(s.config.Keepalive) * time.Second,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			Mode:             s.config.Transport,
			ProxyProtocol:    s.config.ProxyProtocol,
			FallbackAddr:     s.config.FallbackAddr,
			XHTTPPath:        s.config.XHTTPPath,
			XHTTPHost:        s.config.XHTTPHost,
		}
		xhttpServer := transport.NewXHTTPServer(s.ctx, xhttpCfg, s.logger)
		s.setStatusFn(xhttpServer.Status)
		go xhttpServer.Start()


	case config.OBFS, config.OBFSMUX:
		isMux := s.config.Transport == config.OBFSMUX
		label := "OBFS"
		if isMux {
			label = "OBFSMUX"
		}
		obfsServer := transport.NewStreamServer(s.ctx, &transport.StreamServerConfig{
			Label:            label,
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			Mux:              isMux,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			ListenFn: func(ctx context.Context) (net.Listener, error) {
				rawLn, err := network.ListenWithBuffers(
					"tcp",
					s.config.BindAddr,
					s.config.SO_RCVBUF,
					s.config.SO_SNDBUF,
					s.config.MSS,
					time.Duration(s.config.Keepalive)*time.Second,
					!s.config.Nodelay,
				)
				if err != nil {
					return nil, err
				}
				return network.ListenObfs(rawLn, s.config.Token, s.config.ObfsPadMax), nil
			},
		}, s.logger)
		s.setStatusFn(obfsServer.Status)
		go obfsServer.Start()

	case config.REALITY, config.REALITYMUX:
		isMux := s.config.Transport == config.REALITYMUX
		label := "REALITY"
		if isMux {
			label = "REALITYMUX"
		}
		realityServer := transport.NewStreamServer(s.ctx, &transport.StreamServerConfig{
			Label:            label,
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			Mux:              isMux,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			ListenFn: func(ctx context.Context) (net.Listener, error) {
				tlsCfg, err := network.LoadOrGenerateTLSConfig(s.config.TLSCertFile, s.config.TLSKeyFile, s.config.SNI, []string{"h2", "http/1.1"})
				if err != nil {
					return nil, err
				}
				rawLn, err := network.ListenWithBuffers(
					"tcp",
					s.config.BindAddr,
					s.config.SO_RCVBUF,
					s.config.SO_SNDBUF,
					s.config.MSS,
					time.Duration(s.config.Keepalive)*time.Second,
					!s.config.Nodelay,
				)
				if err != nil {
					return nil, err
				}
				return network.ListenReality(ctx, rawLn, network.RealityServerConfig{
					Secret:      s.config.RealitySecret,
					ShortID:     s.config.RealityShortID,
					Dest:        s.config.RealityDest,
					ServerNames: s.config.RealityServerNames,
					TLSConfig:   tlsCfg,
				}), nil
			},
		}, s.logger)
		s.setStatusFn(realityServer.Status)
		go realityServer.Start()

	case config.GRPC, config.GRPCMUX:
		isMux := s.config.Transport == config.GRPCMUX
		label := "GRPC"
		if isMux {
			label = "GRPCMUX"
		}
		grpcServer := transport.NewStreamServer(s.ctx, &transport.StreamServerConfig{
			Label:            label,
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			Mux:              isMux,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			ListenFn: func(ctx context.Context) (net.Listener, error) {
				tlsCfg, err := network.LoadOrGenerateTLSConfig(s.config.TLSCertFile, s.config.TLSKeyFile, s.config.SNI, []string{"h2", "http/1.1"})
				if err != nil {
					return nil, err
				}
				rawLn, err := network.ListenWithBuffers(
					"tcp",
					s.config.BindAddr,
					s.config.SO_RCVBUF,
					s.config.SO_SNDBUF,
					s.config.MSS,
					time.Duration(s.config.Keepalive)*time.Second,
					!s.config.Nodelay,
				)
				if err != nil {
					return nil, err
				}
				return network.ListenGRPC(ctx, rawLn, network.GRPCServerConfig{
					ServiceName:  s.config.GRPCServiceName,
					Token:        s.config.Token,
					FallbackAddr: s.config.FallbackAddr,
					TLSConfig:    tlsCfg,
				})
			},
		}, s.logger)
		s.setStatusFn(grpcServer.Status)
		go grpcServer.Start()

	case config.QUIC, config.QUICMUX:
		isMux := s.config.Transport == config.QUICMUX
		label := "QUIC"
		if isMux {
			label = "QUICMUX"
		}
		quicServer := transport.NewStreamServer(s.ctx, &transport.StreamServerConfig{
			Label:            label,
			BindAddr:         s.config.BindAddr,
			Token:            s.config.Token,
			SnifferLog:       s.config.SnifferLog,
			Ports:            s.config.Ports,
			Sniffer:          s.config.Sniffer,
			Mux:              isMux,
			Heartbeat:        time.Duration(s.config.Heartbeat) * time.Second,
			HeartbeatJitter:  s.config.HeartbeatJitter,
			ChannelSize:      s.config.ChannelSize,
			MuxCon:           s.config.MuxCon,
			MuxVersion:       s.config.MuxVersion,
			MaxFrameSize:     s.config.MaxFrameSize,
			MaxReceiveBuffer: s.config.MaxReceiveBuffer,
			MaxStreamBuffer:  s.config.MaxStreamBuffer,
			WebPort:          s.config.WebPort,
			ProxyProtocol:    s.config.ProxyProtocol,
			AcceptUDP:        s.config.AcceptUDP,
			ListenFn: func(ctx context.Context) (net.Listener, error) {
				tlsCfg, err := network.LoadOrGenerateTLSConfig(s.config.TLSCertFile, s.config.TLSKeyFile, s.config.SNI, []string{"h3"})
				if err != nil {
					return nil, err
				}
				return network.ListenQUIC(ctx, network.QUICServerConfig{
					BindAddr:        s.config.BindAddr,
					TLSConfig:       tlsCfg,
					PortHopRange:    s.config.PortHopRange,
					PortHopInterval: s.config.PortHopInterval,
					Token:           s.config.Token,
				})
			},
		}, s.logger)
		s.setStatusFn(quicServer.Status)
		go quicServer.Start()

	case config.FAILOVER:
		go s.startFailover()

	default:
		s.logger.Errorf("invalid transport type: %s", s.config.Transport)
		return
	}

	<-s.ctx.Done()
	s.logger.Info("all workers stopped successfully")
}

func (s *Server) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
}
