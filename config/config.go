package config

// TransportType defines the type of transport.
type TransportType string

const (
	TCP        TransportType = "tcp"
	TCPMUX     TransportType = "tcpmux"
	TLS        TransportType = "tls"
	TLSMUX     TransportType = "tlsmux"
	WS         TransportType = "ws"
	WSS        TransportType = "wss"
	WSMUX      TransportType = "wsmux"
	WSSMUX     TransportType = "wssmux"
	UDP        TransportType = "udp"
	KCP        TransportType = "kcp"
	KCPMUX     TransportType = "kcpmux"
	XHTTP      TransportType = "xhttp"
	XHTTPS     TransportType = "xhttps"
	XHTTPMUX   TransportType = "xhttpmux"
	XHTTPSMUX  TransportType = "xhttpsmux"
	OBFS       TransportType = "obfs"
	OBFSMUX    TransportType = "obfsmux"
	REALITY    TransportType = "reality"
	REALITYMUX TransportType = "realitymux"
	GRPC       TransportType = "grpc"
	GRPCMUX    TransportType = "grpcmux"
	QUIC       TransportType = "quic"
	QUICMUX    TransportType = "quicmux"
	FAILOVER   TransportType = "failover"
)

type ServerConfig struct {
	BindAddr         string        `toml:"bind_addr"`
	Transport        TransportType `toml:"transport"`
	Token            string        `toml:"token"`
	Nodelay          bool          `toml:"nodelay"`
	Keepalive        int           `toml:"keepalive_period"`
	ChannelSize      int           `toml:"channel_size"`
	LogLevel         string        `toml:"log_level"`
	Ports            []string      `toml:"ports"`
	PPROF            bool          `toml:"pprof"`
	MuxSession       int           `toml:"mux_session"`
	MuxVersion       int           `toml:"mux_version"`
	MaxFrameSize     int           `toml:"mux_framesize"`
	MaxReceiveBuffer int           `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int           `toml:"mux_streambuffer"`
	Sniffer          bool          `toml:"sniffer"`
	WebPort          int           `toml:"web_port"`
	WebBind          string        `toml:"web_bind"`
	WebToken         string        `toml:"web_token"`
	SnifferLog       string        `toml:"sniffer_log"`
	TLSCertFile      string        `toml:"tls_cert"`
	TLSKeyFile       string        `toml:"tls_key"`
	SNI              string        `toml:"sni"`
	Heartbeat        int           `toml:"heartbeat"`
	HeartbeatJitter  int           `toml:"heartbeat_jitter"`
	MuxCon           int           `toml:"mux_con"`
	AcceptUDP        bool          `toml:"accept_udp"`
	SkipOptz         bool          `toml:"skip_optz"`
	MSS              int           `toml:"mss"`
	SO_RCVBUF        int           `toml:"so_rcvbuf"`
	SO_SNDBUF        int           `toml:"so_sndbuf"`
	ProxyProtocol    bool          `toml:"proxy_protocol"`
	FallbackAddr     string        `toml:"fallback_addr"`
	RateLimitMbps    float64       `toml:"rate_limit_mbps"`

	// KCP & Port Hopping options
	KCPMode         string `toml:"kcp_mode"`
	KCPKey          string `toml:"kcp_key"`
	KCPCrypt        string `toml:"kcp_crypt"`
	KCPNoFEC        bool   `toml:"kcp_nofec"`
	KCPDataShard    int    `toml:"kcp_datashard"`
	KCPParityShard  int    `toml:"kcp_parityshard"`
	KCPMTU          int    `toml:"kcp_mtu"`
	KCPSndWnd       int    `toml:"kcp_sndwnd"`
	KCPRcvWnd       int    `toml:"kcp_rcvwnd"`
	KCPNoDelay      int    `toml:"kcp_nodelay"`
	KCPInterval     int    `toml:"kcp_interval"`
	KCPResend       int    `toml:"kcp_resend"`
	KCPNC           int    `toml:"kcp_nc"`
	KCPAcksNoDelay  bool   `toml:"kcp_acknodelay"`
	KCPDSCP         int    `toml:"kcp_dscp"`
	PortHopRange    string `toml:"port_hop_range"`
	PortHopInterval int    `toml:"port_hop_interval"`

	// XHTTP & Anti-DPI options
	XHTTPPath   string `toml:"xhttp_path"`
	XHTTPHost   string `toml:"xhttp_host"`
	XHTTPMode   string `toml:"xhttp_mode"`
	TLSFragment bool   `toml:"tls_fragment"`

	// Obfuscated AEAD TCP options (v1.2.0)
	ObfsPadMax int `toml:"obfs_pad_max"`

	// REALITY Anti-Probe TLS 1.3 options (v1.2.0)
	RealityDest        string   `toml:"reality_dest"`
	RealityShortID     string   `toml:"reality_short_id"`
	RealitySecret      string   `toml:"reality_secret"`
	RealityServerNames []string `toml:"reality_server_names"`

	// gRPC over HTTP/2 options (v1.2.0)
	GRPCServiceName string `toml:"grpc_service_name"`
	GRPCAuthority   string `toml:"grpc_authority"`

	// Multi-Transport Failover
	FailoverTransports []string `toml:"failover_transports"`
	FailoverBasePort   int      `toml:"failover_base_port"`
	FailoverProbeSec   int      `toml:"failover_probe_sec"`
	FailoverRestoreSec int      `toml:"failover_restore_sec"`

	// Game Mode (Multi-Copy Low-Latency Encrypted UDP Datagrams)
	GameMode     bool     `toml:"game_mode"`
	GameCopies   int      `toml:"game_copies"`
	GameBasePort int      `toml:"game_base_port"`
	GamePorts    []string `toml:"game_ports"`
}

type ClientConfig struct {
	RemoteAddr       string        `toml:"remote_addr"`
	Transport        TransportType `toml:"transport"`
	Token            string        `toml:"token"`
	ConnectionPool   int           `toml:"connection_pool"`
	RetryInterval    int           `toml:"retry_interval"`
	Nodelay          bool          `toml:"nodelay"`
	Keepalive        int           `toml:"keepalive_period"`
	LogLevel         string        `toml:"log_level"`
	PPROF            bool          `toml:"pprof"`
	MuxSession       int           `toml:"mux_session"`
	MuxVersion       int           `toml:"mux_version"`
	MaxFrameSize     int           `toml:"mux_framesize"`
	MaxReceiveBuffer int           `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int           `toml:"mux_streambuffer"`
	Sniffer          bool          `toml:"sniffer"`
	WebPort          int           `toml:"web_port"`
	WebBind          string        `toml:"web_bind"`
	WebToken         string        `toml:"web_token"`
	SnifferLog       string        `toml:"sniffer_log"`
	DialTimeout      int           `toml:"dial_timeout"`
	AggressivePool   bool          `toml:"aggressive_pool"`
	EdgeIP           string        `toml:"edge_ip"`
	EdgeIPs          []string      `toml:"edge_ips"`
	SNI              string        `toml:"sni"`
	UTLSFingerprint  string        `toml:"utls_fingerprint"`
	SkipOptz         bool          `toml:"skip_optz"`
	MSS              int           `toml:"mss"`
	SO_RCVBUF        int           `toml:"so_rcvbuf"`
	SO_SNDBUF        int           `toml:"so_sndbuf"`
	RateLimitMbps    float64       `toml:"rate_limit_mbps"`

	// KCP & Port Hopping options
	KCPMode         string `toml:"kcp_mode"`
	KCPKey          string `toml:"kcp_key"`
	KCPCrypt        string `toml:"kcp_crypt"`
	KCPNoFEC        bool   `toml:"kcp_nofec"`
	KCPDataShard    int    `toml:"kcp_datashard"`
	KCPParityShard  int    `toml:"kcp_parityshard"`
	KCPMTU          int    `toml:"kcp_mtu"`
	KCPSndWnd       int    `toml:"kcp_sndwnd"`
	KCPRcvWnd       int    `toml:"kcp_rcvwnd"`
	KCPNoDelay      int    `toml:"kcp_nodelay"`
	KCPInterval     int    `toml:"kcp_interval"`
	KCPResend       int    `toml:"kcp_resend"`
	KCPNC           int    `toml:"kcp_nc"`
	KCPAcksNoDelay  bool   `toml:"kcp_acknodelay"`
	KCPDSCP         int    `toml:"kcp_dscp"`
	PortHopRange    string `toml:"port_hop_range"`
	PortHopInterval int    `toml:"port_hop_interval"`

	// XHTTP & Anti-DPI options
	XHTTPPath   string `toml:"xhttp_path"`
	XHTTPHost   string `toml:"xhttp_host"`
	XHTTPMode   string `toml:"xhttp_mode"`
	TLSFragment bool   `toml:"tls_fragment"`

	// Obfuscated AEAD TCP options (v1.2.0)
	ObfsPadMax int `toml:"obfs_pad_max"`

	// REALITY Anti-Probe TLS 1.3 options (v1.2.0)
	RealityShortID string `toml:"reality_short_id"`
	RealitySecret  string `toml:"reality_secret"`

	// gRPC over HTTP/2 options (v1.2.0)
	GRPCServiceName string `toml:"grpc_service_name"`
	GRPCAuthority   string `toml:"grpc_authority"`

	// Multi-Transport Failover
	FailoverTransports []string `toml:"failover_transports"`
	FailoverBasePort   int      `toml:"failover_base_port"`
	FailoverProbeSec   int      `toml:"failover_probe_sec"`
	FailoverRestoreSec int      `toml:"failover_restore_sec"`

	// Game Mode (Multi-Copy Low-Latency Encrypted UDP Datagrams)
	GameMode     bool     `toml:"game_mode"`
	GameCopies   int      `toml:"game_copies"`
	GameBasePort int      `toml:"game_base_port"`
	GamePorts    []string `toml:"game_ports"`
}

type Config struct {
	Server ServerConfig `toml:"server"`
	Client ClientConfig `toml:"client"`
}
