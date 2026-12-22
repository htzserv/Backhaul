package transport

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/handlers"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/musix/backhaul/internal/web"
	"github.com/sirupsen/logrus"
	"github.com/xtaci/smux"
)

type StreamClientConfig struct {
	Label            string
	RemoteAddr       string
	Token            string
	SnifferLog       string
	TunnelStatus     string
	Sniffer          bool
	Mux              bool
	KeepAlive        time.Duration
	RetryInterval    time.Duration
	DialTimeOut      time.Duration
	ConnPoolSize     int
	WebPort          int
	AggressivePool   bool
	MuxVersion       int
	MaxFrameSize     int
	MaxReceiveBuffer int
	MaxStreamBuffer  int
	MSS              int
	SO_RCVBUF        int
	SO_SNDBUF        int
	DialFn           func(ctx context.Context, isControl bool) (net.Conn, error)
}

type StreamClientTransport struct {
	config          *StreamClientConfig
	smuxConfig      *smux.Config
	parentctx       context.Context
	ctx             context.Context
	cancel          context.CancelFunc
	logger          *logrus.Logger
	controlMu       sync.RWMutex
	controlChannel  net.Conn
	usageMonitor    *web.Usage
	restartMutex    sync.Mutex
	poolConnections int32
	loadConnections int32
	controlFlow     chan struct{}
}

func NewStreamClient(parentCtx context.Context, cfg *StreamClientConfig, logger *logrus.Logger) *StreamClientTransport {
	ctx, cancel := context.WithCancel(parentCtx)
	return &StreamClientTransport{
		smuxConfig: &smux.Config{
			Version:           cfg.MuxVersion,
			KeepAliveInterval: 20 * time.Second,
			KeepAliveTimeout:  40 * time.Second,
			MaxFrameSize:      cfg.MaxFrameSize,
			MaxReceiveBuffer:  cfg.MaxReceiveBuffer,
			MaxStreamBuffer:   cfg.MaxStreamBuffer,
		},
		config:       cfg,
		parentctx:    parentCtx,
		ctx:          ctx,
		cancel:       cancel,
		logger:       logger,
		usageMonitor: web.NewDataStore(fmt.Sprintf(":%v", cfg.WebPort), ctx, cfg.SnifferLog, cfg.Sniffer, &cfg.TunnelStatus, logger),
		controlFlow:  make(chan struct{}, 100),
	}
}

func (c *StreamClientTransport) modeLabel() string {
	if c.config.Label != "" {
		return c.config.Label
	}
	if c.config.Mux {
		return "STREAMMUX"
	}
	return "STREAM"
}

func (c *StreamClientTransport) getControl() net.Conn {
	c.controlMu.RLock()
	defer c.controlMu.RUnlock()
	return c.controlChannel
}

func (c *StreamClientTransport) setControl(conn net.Conn) {
	c.controlMu.Lock()
	c.controlChannel = conn
	c.controlMu.Unlock()
}

func (c *StreamClientTransport) Start() {
	if c.config.WebPort > 0 {
		go c.usageMonitor.Monitor()
	}
	c.usageMonitor.SetStatus(fmt.Sprintf("Disconnected (%s)", c.modeLabel()))
	go c.channelDialer()
}

func (c *StreamClientTransport) Restart() {
	if !c.restartMutex.TryLock() {
		return
	}
	defer c.restartMutex.Unlock()

	c.logger.Infof("restarting %s client...", c.modeLabel())
	if cc := c.getControl(); cc != nil {
		_ = cc.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = utils.SendBinaryByte(cc, utils.SG_Closed)
		_ = cc.Close()
	}
	if c.cancel != nil {
		c.cancel()
	}
	if c.parentctx.Err() != nil {
		return
	}
	select {
	case <-c.parentctx.Done():
		return
	case <-time.After(1500 * time.Millisecond):
	}

	ctx, cancel := context.WithCancel(c.parentctx)
	c.ctx = ctx
	c.cancel = cancel
	c.setControl(nil)
	c.usageMonitor = web.NewDataStore(fmt.Sprintf(":%v", c.config.WebPort), ctx, c.config.SnifferLog, c.config.Sniffer, &c.config.TunnelStatus, c.logger)
	atomic.StoreInt32(&c.poolConnections, 0)
	atomic.StoreInt32(&c.loadConnections, 0)
	c.controlFlow = make(chan struct{}, 100)

	go c.Start()
}

func (c *StreamClientTransport) channelDialer() {
	c.logger.Infof("attempting to establish %s control channel to %s...", c.modeLabel(), c.config.RemoteAddr)
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
			conn, err := c.config.DialFn(c.ctx, true)
			if err != nil {
				c.logger.Errorf("%s channel dialer: %v", c.modeLabel(), err)
				select {
				case <-c.ctx.Done():
					return
				case <-time.After(c.config.RetryInterval):
				}
				continue
			}

			if err := utils.SendBinaryTransportString(conn, c.config.Token, utils.SG_Chan); err != nil {
				_ = conn.Close()
				time.Sleep(c.config.RetryInterval)
				continue
			}

			_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
			msg, _, err := utils.ReceiveBinaryTransportString(conn)
			if err != nil || !utils.EqualToken(msg, c.config.Token) {
				_ = conn.Close()
				time.Sleep(c.config.RetryInterval)
				continue
			}
			_ = conn.SetReadDeadline(time.Time{})

			c.setControl(conn)
			c.logger.Infof("%s control channel established successfully", c.modeLabel())
			c.usageMonitor.SetStatus(fmt.Sprintf("Connected (%s)", c.modeLabel()))

			go c.poolMaintainer()
			go c.channelHandler()
			return
		}
	}
}

func (c *StreamClientTransport) poolMaintainer() {
	for i := 0; i < c.config.ConnPoolSize; i++ {
		go c.tunnelDialer()
	}

	a, b, x, y := 4, 5, 3, 4.0
	if c.config.AggressivePool {
		a, b, x, y = 1, 2, 0, 0.75
	}

	tickerPool := time.NewTicker(1 * time.Second)
	defer tickerPool.Stop()
	tickerLoad := time.NewTicker(10 * time.Second)
	defer tickerLoad.Stop()

	newPoolSize := c.config.ConnPoolSize
	var poolConnectionsSum int32

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-tickerPool.C:
			atomic.AddInt32(&poolConnectionsSum, atomic.LoadInt32(&c.poolConnections))
		case <-tickerLoad.C:
			loadConnections := (int(atomic.LoadInt32(&c.loadConnections)) + 9) / 10
			atomic.StoreInt32(&c.loadConnections, 0)
			poolConnectionsAvg := (int(atomic.LoadInt32(&poolConnectionsSum)) + 9) / 10
			atomic.StoreInt32(&poolConnectionsSum, 0)

			maxPoolSize := c.config.ConnPoolSize * 8
			if maxPoolSize < 128 {
				maxPoolSize = 128
			}
			if (loadConnections+a) > poolConnectionsAvg*b && newPoolSize < maxPoolSize {
				newPoolSize++
				go c.tunnelDialer()
			} else if float64(loadConnections+x) < float64(poolConnectionsAvg)*y && newPoolSize > c.config.ConnPoolSize {
				newPoolSize--
				select {
				case c.controlFlow <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (c *StreamClientTransport) channelHandler() {
	cc := c.getControl()
	if cc == nil {
		return
	}
	msgChan := make(chan byte, 1000)
	go func() {
		for {
			select {
			case <-c.ctx.Done():
				return
			default:
				readTimeout := c.config.KeepAlive * 2
				if readTimeout < 120*time.Second {
					readTimeout = 120 * time.Second
				}
				_ = cc.SetReadDeadline(time.Now().Add(readTimeout))
				msg, err := utils.ReceiveBinaryByte(cc)
				if err != nil {
					if c.ctx.Err() == nil {
						c.logger.Warnf("%s control channel closed: %v", c.modeLabel(), err)
						go c.Restart()
					}
					return
				}
				select {
				case msgChan <- msg:
				case <-c.ctx.Done():
					return
				}
			}
		}
	}()

	for {
		select {
		case <-c.ctx.Done():
			_ = cc.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_ = utils.SendBinaryByte(cc, utils.SG_Closed)
			return
		case msg := <-msgChan:
			switch msg {
			case utils.SG_Chan:
				atomic.AddInt32(&c.loadConnections, 1)
				select {
				case <-c.controlFlow:
				default:
					go c.tunnelDialer()
				}
			case utils.SG_HB:
				_ = utils.SendBinaryByte(cc, utils.SG_HB)
			case utils.SG_Closed:
				c.logger.Infof("received farewell goodbye from %s server, reconnecting...", c.modeLabel())
				go c.Restart()
				return
			default:
				go c.Restart()
				return
			}
		}
	}
}

func (c *StreamClientTransport) tunnelDialer() {
	conn, err := c.config.DialFn(c.ctx, false)
	if err != nil {
		c.logger.Debugf("%s tunnel dialer: %v", c.modeLabel(), err)
		return
	}

	if err := utils.SendBinaryTransportString(conn, c.config.Token, utils.SG_TCP); err != nil {
		_ = conn.Close()
		return
	}

	atomic.AddInt32(&c.poolConnections, 1)

	if c.config.Mux {
		defer atomic.AddInt32(&c.poolConnections, -1)
		session, err := smux.Server(conn, c.smuxConfig)
		if err != nil {
			_ = conn.Close()
			return
		}
		stopClose := context.AfterFunc(c.ctx, func() { _ = session.Close() })
		defer stopClose()
		defer session.Close()
		for {
			select {
			case <-c.ctx.Done():
				return
			default:
				stream, err := session.AcceptStream()
				if err != nil {
					return
				}
				go func(st *smux.Stream) {
					_ = st.SetReadDeadline(time.Now().Add(8 * time.Second))
					remoteAddr, err := utils.ReceiveBinaryString(st)
					_ = st.SetReadDeadline(time.Time{})
					if err != nil {
						_ = st.Close()
						return
					}
					c.localDialer(st, remoteAddr)
				}(stream)
			}
		}
	}

	stopClose := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	remoteAddr, tr, err := utils.ReceiveBinaryTransportString(conn)
	stopClose()
	atomic.AddInt32(&c.poolConnections, -1)
	if err != nil {
		_ = conn.Close()
		return
	}
	if tr == utils.SG_UDP {
		port, resolvedAddr, err := network.ResolveRemoteAddr(remoteAddr)
		if err != nil {
			_ = conn.Close()
			return
		}
		UDPDialer(conn, resolvedAddr, c.logger, c.usageMonitor, port, c.config.Sniffer)
		return
	}
	c.localDialer(conn, remoteAddr)
}

func (c *StreamClientTransport) localDialer(tunnelConn net.Conn, remoteAddr string) {
	port, resolvedAddr, err := network.ResolveRemoteAddr(remoteAddr)
	if err != nil {
		_ = tunnelConn.Close()
		return
	}
	var sendBuf, recvBuf int
	if strings.Contains(resolvedAddr, "127.0.0.1") {
		sendBuf = 32 * 1024
		recvBuf = 32 * 1024
	} else {
		sendBuf = c.config.SO_SNDBUF
		recvBuf = c.config.SO_RCVBUF
	}
	localConn, err := network.TcpDialer(c.ctx, resolvedAddr, "", c.config.DialTimeOut, c.config.KeepAlive, true, 1, recvBuf, sendBuf, c.config.MSS)
	if err != nil {
		_ = tunnelConn.Close()
		return
	}
	handlers.TCPConnectionHandler(c.ctx, false, tunnelConn, localConn, c.logger, c.usageMonitor, port, c.config.Sniffer)
}
