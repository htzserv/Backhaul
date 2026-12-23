package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	stdnet "net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"

	"github.com/sirupsen/logrus"
)

type Usage struct {
	dataStore    sync.Map
	listenAddr   string
	shutdownCtx  context.Context
	cancelFunc   context.CancelFunc
	server       *http.Server
	logger       *logrus.Logger
	sniffer      bool
	snifferLog   string
	mu           sync.Mutex
	totalTraffic atomic.Uint64
	statusMu     sync.RWMutex
	tunnelStatus *string
	startedAt    time.Time
	hbSent       atomic.Uint64
	hbRecv       atomic.Uint64
	rttMicros    atomic.Int64
	saveMu       sync.Mutex // serializes saveUsageData runs
	statsMu      sync.Mutex // guards the stats cache below
	cachedStats  *SystemStats
	cachedAt     time.Time
	prevNetSent  uint64
	prevNetRecv  uint64
	prevNetAt    time.Time
}

const statsCacheTTL = 3 * time.Second

// Web interface access settings (set once from the config via Configure).
var (
	accessMu    sync.RWMutex
	accessBind  string
	accessToken string
)

// Configure sets the optional bind host (e.g. "127.0.0.1") and the optional
// access token for the web interface. Empty values keep the defaults
// (listen on all interfaces, no authentication).
func Configure(bindHost, token string) {
	accessMu.Lock()
	accessBind = strings.TrimSpace(bindHost)
	accessToken = token
	accessMu.Unlock()
}

func accessSettings() (string, string) {
	accessMu.RLock()
	defer accessMu.RUnlock()
	return accessBind, accessToken
}

const authCookie = "bh_token"

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// withAuth protects the handler with the given token. The token may be sent as
// "Authorization: Bearer <token>", "X-Token: <token>", "?token=<token>" or via
// the cookie that is set after a successful "?token=" visit (used by the page).
func withAuth(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	want := []byte(token)
	wantCookie := []byte(tokenHash(token))
	eq := func(got string, want []byte) bool {
		return got != "" && subtle.ConstantTimeCompare([]byte(got), want) == 1
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("token"); eq(q, want) {
			http.SetCookie(w, &http.Cookie{
				Name:     authCookie,
				Value:    tokenHash(token),
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			next.ServeHTTP(w, r)
			return
		}
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") && eq(strings.TrimSpace(h[7:]), want) {
			next.ServeHTTP(w, r)
			return
		}
		if eq(r.Header.Get("X-Token"), want) {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie(authCookie); err == nil && eq(c.Value, wantCookie) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="backhaul"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

type PortUsage struct {
	Port  int
	Usage uint64
}

type SystemStats struct {
	TunnelStatus    string `json:"tunnelStatus"`
	CPUUsage        string `json:"cpuUsage"`
	RAMUsage        string `json:"ramUsage"`
	DiskUsage       string `json:"diskUsage"`
	SwapUsage       string `json:"swapUsage"`
	NetworkTraffic  string `json:"networkTraffic"`
	UploadSpeed     string `json:"uploadSpeed"`
	DownloadSpeed   string `json:"downloadSpeed"`
	BackhaulTraffic string `json:"backhaulTraffic"`
	Sniffer         string `json:"sniffer"`
	AllConnections  string `json:"allConnections"`
}

func NewDataStore(listenAddr string, shutdownCtx context.Context, snifferLog string, sniffer bool, tunnelStatus *string, logger *logrus.Logger) *Usage {
	ctx, cancel := context.WithCancel(shutdownCtx)
	u := &Usage{
		listenAddr:   listenAddr,
		shutdownCtx:  ctx,
		cancelFunc:   cancel,
		logger:       logger,
		sniffer:      sniffer,
		snifferLog:   snifferLog,
		tunnelStatus: tunnelStatus,
		startedAt:    time.Now(),
	}
	return u
}

func (m *Usage) Monitor() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handleIndex) // handle index
	mux.HandleFunc("/stats", m.statsHandler)
	mux.HandleFunc("/health", m.handleHealth)
	mux.HandleFunc("/metrics", m.handleMetrics)
	if m.sniffer {
		mux.HandleFunc("/data", m.handleData) // New route for JSON data
	}
	bindHost, token := accessSettings()
	addr := m.listenAddr
	if bindHost != "" {
		if _, port, err := stdnet.SplitHostPort(addr); err == nil {
			addr = stdnet.JoinHostPort(bindHost, port)
		}
	}
	if token == "" && bindHost == "" {
		m.logger.Warn("web interface is reachable from all interfaces without a token; set web_token and/or web_bind to restrict access")
	}
	m.server = &http.Server{
		Addr:              addr,
		Handler:           withAuth(token, mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Load the previously persisted total so the counter survives restarts
	if m.sniffer {
		m.loadInitialTotal()
	}

	go func() {
		<-m.shutdownCtx.Done()

		// Persist any usage that has not been saved yet
		if m.sniffer {
			m.saveUsageData()
		}

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		// Attempt to gracefully shut down the server
		if err := m.server.Shutdown(shutdownCtx); err != nil {
			m.logger.Errorf("sniffer server shutdown error: %v", err)
		}
	}()

	// start save data
	if m.sniffer {
		go func() {
			ticker := time.NewTicker(15 * time.Second) // every 15 seconds
			defer ticker.Stop()

			for {
				select {
				case <-ticker.C:
					m.saveUsageData()
				case <-m.shutdownCtx.Done():
					return
				}
			}
		}()
	}
	// Start the server
	m.logger.Info("sniffer service listening on: ", addr)
	if err := m.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		m.logger.Errorf("sniffer server error: %v", err)
	}
}

//go:embed index.html
var indexHTML embed.FS

var (
	indexTmplOnce sync.Once
	indexTmpl     *template.Template
	indexTmplErr  error
)

func (m *Usage) handleIndex(w http.ResponseWriter, r *http.Request) {
	usageData := m.getUsageFromFile()
	readableData := m.usageDataWithReadableUsage(usageData)

	indexTmplOnce.Do(func() {
		indexTmpl, indexTmplErr = template.ParseFS(indexHTML, "index.html")
	})
	if indexTmplErr != nil {
		m.logger.Errorf("error parsing template: %v", indexTmplErr)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	err := indexTmpl.Execute(w, readableData)
	if err != nil {
		m.logger.Errorf("error executing template: %v", err)
	}
}

func (m *Usage) handleData(w http.ResponseWriter, r *http.Request) {
	usageData := m.getUsageFromFile()
	readableData := m.usageDataWithReadableUsage(usageData)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(readableData); err != nil {
		m.logger.Errorf("error encoding JSON response: %v", err)
	}
}

func (m *Usage) statsHandler(w http.ResponseWriter, r *http.Request) {
	stats, err := m.getSystemStats()
	if err != nil {
		m.logger.Error("Error fetching system stats:", err)
		http.Error(w, "failed to collect system stats", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		m.logger.Error("Error encoding JSON:", err)
	}
}

func (m *Usage) AddOrUpdatePort(port int, usage uint64) {
	if m == nil {
		return
	}
	// Keep the live total up to date (no need to wait for the periodic save)
	m.totalTraffic.Add(usage)
	if !m.sniffer {
		return
	}
	m.addToStore(port, usage)
}

// addToStore adds usage to the in-memory per-port store lock-free using *atomic.Uint64.
func (m *Usage) addToStore(port int, usage uint64) {
	if v, ok := m.dataStore.Load(port); ok {
		v.(*atomic.Uint64).Add(usage)
		return
	}
	ctr := &atomic.Uint64{}
	actual, _ := m.dataStore.LoadOrStore(port, ctr)
	actual.(*atomic.Uint64).Add(usage)
}

// loadInitialTotal seeds the total counter with the usage persisted on disk.
func (m *Usage) loadInitialTotal() {
	var sum uint64
	for _, u := range m.getUsageFromFile() {
		sum += u.Usage
	}
	m.totalTraffic.Add(sum)
}

func (m *Usage) saveUsageData() {
	// Never run two saves at the same time (they read-modify-write the same file)
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	// Step 1: Load existing usage data from the JSON file
	var existingUsageData []PortUsage
	file, err := os.Open(m.snifferLog)
	if err == nil {
		decErr := json.NewDecoder(file).Decode(&existingUsageData)
		file.Close()
		if decErr != nil {
			// Keep a copy of the unreadable file and start fresh instead of failing forever
			m.logger.Errorf("error decoding JSON data (moving corrupt file aside): %v", decErr)
			if rerr := os.Rename(m.snifferLog, m.snifferLog+".corrupt"); rerr != nil {
				m.logger.Errorf("error moving corrupt usage file: %v", rerr)
				return
			}
			existingUsageData = nil
		}
	} else if !os.IsNotExist(err) {
		// Log any error except file not existing
		m.logger.Errorf("error opening JSON file: %v", err)
		return
	}

	// Step 2: Get current usage data from sync.Map
	currentUsageData := m.collectUsageDataFromSyncMap()
	if len(currentUsageData) == 0 {
		return // nothing new to persist
	}

	// If anything below fails, put the collected usage back so it is not lost
	restore := func() {
		for _, u := range currentUsageData {
			m.addToStore(u.Port, u.Usage)
		}
	}

	// Step 3: Merge the existing and current usage data into a map to avoid duplicates
	usageMap := make(map[int]PortUsage)
	for _, usage := range existingUsageData {
		usageMap[usage.Port] = usage
	}
	for _, usage := range currentUsageData {
		if existing, exists := usageMap[usage.Port]; exists {
			existing.Usage += usage.Usage
			usageMap[usage.Port] = existing
		} else {
			usageMap[usage.Port] = usage
		}
	}

	// Step 4: Convert the map back to a slice
	mergedUsageData := make([]PortUsage, 0, len(usageMap))
	for _, usage := range usageMap {
		mergedUsageData = append(mergedUsageData, usage)
	}

	// Step 5: Convert merged data to JSON
	data, err := json.MarshalIndent(mergedUsageData, "", "  ")
	if err != nil {
		m.logger.Errorf("error marshalling usage data: %v", err)
		restore()
		return
	}

	// Step 6: Write atomically via unique temp file in same dir so concurrent reloads never clobber .tmp
	tmpFile, err := os.CreateTemp(filepath.Dir(m.snifferLog), ".sniffer-*.tmp")
	if err != nil {
		m.logger.Errorf("error creating temp usage file: %v", err)
		restore()
		return
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		m.logger.Errorf("error writing usage data to file: %v", err)
		restore()
		return
	}
	_ = tmpFile.Chmod(0644)
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		m.logger.Errorf("error closing temp usage file: %v", err)
		restore()
		return
	}
	if err := os.Rename(tmp, m.snifferLog); err != nil {
		m.logger.Errorf("error replacing usage data file: %v", err)
		_ = os.Remove(tmp)
		restore()
	}
}

func (m *Usage) getUsageFromFile() []PortUsage {
	if !m.sniffer {
		return nil
	}
	if _, err := os.Stat(m.snifferLog); os.IsNotExist(err) {
		file, err := os.OpenFile(m.snifferLog, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
		if err != nil {
			m.logger.Errorf("error creating file: %v", err)
			return nil
		}
		defer file.Close()
		if _, err := file.Write([]byte("[]")); err != nil {
			m.logger.Errorf("error writing initial usage file: %v", err)
		}
		return nil
	}

	var usageData []PortUsage

	// Open the JSON file
	file, err := os.Open(m.snifferLog)
	if err != nil {
		m.logger.Errorf("error opening JSON file: %v", err)
		return nil
	}
	defer file.Close()

	// Decode the JSON file into the usageData slice
	err = json.NewDecoder(file).Decode(&usageData)
	if err != nil {
		m.logger.Errorf("error decoding JSON data: %v", err)
		return nil
	}

	// Sort usageData by Port in ascending order
	sort.Slice(usageData, func(i, j int) bool {
		return usageData[i].Port < usageData[j].Port
	})

	return usageData
}

// converts the byte usage to a human-readable format
func (m *Usage) usageDataWithReadableUsage(usageData []PortUsage) []struct {
	Port          int
	ReadableUsage string
} {
	var result []struct {
		Port          int
		ReadableUsage string
	}

	for _, portUsage := range usageData {
		result = append(result, struct {
			Port          int
			ReadableUsage string
		}{
			Port:          portUsage.Port,
			ReadableUsage: m.convertBytesToReadable(portUsage.Usage),
		})
	}

	return result
}

// collectUsageDataFromSyncMap atomically drains per-port deltas without blocking writers.
func (m *Usage) collectUsageDataFromSyncMap() []PortUsage {
	var usageData []PortUsage
	m.dataStore.Range(func(key, value interface{}) bool {
		if port, ok := key.(int); ok {
			if ctr, ok2 := value.(*atomic.Uint64); ok2 {
				if delta := ctr.Swap(0); delta > 0 {
					usageData = append(usageData, PortUsage{Port: port, Usage: delta})
				}
			}
		}
		return true
	})
	return usageData
}

// ConvertBytesToReadable converts bytes into a human-readable format (KB, MB, GB)
func (m *Usage) convertBytesToReadable(bytes uint64) string {
	const (
		KB = 1 << (10 * 1) // 1024 bytes
		MB = 1 << (10 * 2) // 1024 KB
		GB = 1 << (10 * 3) // 1024 MB
		TB = 1 << (10 * 4) // 1024 TB
	)

	switch {
	case bytes >= TB:
		return fmt.Sprintf("%.2f TB", float64(bytes)/float64(TB))
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.2f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes) // Bytes
	}
}

// getSystemStats returns the system stats, cached for a few seconds so that
// frequent polling does not cause repeated 1s sampling and heavy syscalls.
func (m *Usage) getSystemStats() (*SystemStats, error) {
	m.statsMu.Lock()
	defer m.statsMu.Unlock()

	if m.cachedStats == nil || time.Since(m.cachedAt) >= statsCacheTTL {
		stats, err := m.collectSystemStats()
		if err != nil {
			return nil, err
		}
		m.cachedStats = stats
		m.cachedAt = time.Now()
	}

	cp := *m.cachedStats
	// These two are cheap and should always be fresh
	cp.TunnelStatus = m.GetStatus()
	cp.BackhaulTraffic = m.convertBytesToReadable(m.totalTraffic.Load())
	return &cp, nil
}

func countActiveConnectionsFast() string {
	if runtime.GOOS != "linux" {
		return "N/A"
	}
	var total int64
	found := false
	for _, p := range []string{"/proc/net/sockstat", "/proc/net/sockstat6"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		found = true
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) < 3 {
				continue
			}
			if (f[0] == "TCP:" || f[0] == "TCP6:" || f[0] == "UDP:" || f[0] == "UDP6:") && f[1] == "inuse" {
				if v, perr := strconv.ParseInt(f[2], 10, 64); perr == nil {
					total += v
				}
			}
		}
	}
	if !found {
		return "N/A"
	}
	return strconv.FormatInt(total, 10)
}

func (m *Usage) collectSystemStats() (*SystemStats, error) {
	now := time.Now()

	// Get CPU usage (non-blocking delta since previous call)
	cpuPercent, err := cpu.Percent(0, false)
	if err != nil {
		return nil, err
	}
	if len(cpuPercent) == 0 {
		return nil, fmt.Errorf("no CPU usage data available")
	}

	// Get RAM usage
	memStats, err := mem.VirtualMemory()
	if err != nil {
		return nil, err
	}

	// Get Disk usage
	diskStats, err := disk.Usage("/")
	if err != nil {
		return nil, err
	}

	// Get Swap usage
	swapStats, err := mem.SwapMemory()
	if err != nil {
		return nil, err
	}

	// Get Network traffic (single call; compute delta speed without blocking 1s sleep)
	netStats, err := net.IOCounters(false)
	if err != nil {
		return nil, err
	}
	if len(netStats) == 0 {
		return nil, fmt.Errorf("no network IO counters found")
	}

	var uploadSpeed, downloadSpeed float64
	if !m.prevNetAt.IsZero() {
		dt := now.Sub(m.prevNetAt).Seconds()
		if dt >= 0.2 {
			if netStats[0].BytesSent >= m.prevNetSent {
				uploadSpeed = float64(netStats[0].BytesSent-m.prevNetSent) / dt
			}
			if netStats[0].BytesRecv >= m.prevNetRecv {
				downloadSpeed = float64(netStats[0].BytesRecv-m.prevNetRecv) / dt
			}
		}
	}
	m.prevNetSent = netStats[0].BytesSent
	m.prevNetRecv = netStats[0].BytesRecv
	m.prevNetAt = now

	// Lightweight kernel socket count (avoids gopsutil net.Connections("all") /proc/*/fd scan)
	connectionsCount := countActiveConnectionsFast()

	stats := &SystemStats{
		TunnelStatus:    m.GetStatus(),
		CPUUsage:        m.formatFloat(cpuPercent[0]),
		RAMUsage:        m.convertBytesToReadable(memStats.Used),
		DiskUsage:       m.convertBytesToReadable(diskStats.Used),
		SwapUsage:       m.convertBytesToReadable(swapStats.Used),
		NetworkTraffic:  m.convertBytesToReadable(netStats[0].BytesSent + netStats[0].BytesRecv),
		DownloadSpeed:   m.formatSpeed(downloadSpeed),
		UploadSpeed:     m.formatSpeed(uploadSpeed),
		BackhaulTraffic: m.convertBytesToReadable(m.totalTraffic.Load()),
		Sniffer:         map[bool]string{true: "Running", false: "Not running"}[m.sniffer],
		AllConnections:  connectionsCount,
	}

	return stats, nil
}

func (m *Usage) formatSpeed(bytesPerSec float64) string {
	if bytesPerSec >= 1e9 {
		return fmt.Sprintf("%.2f GB/s", bytesPerSec/1e9)
	} else if bytesPerSec >= 1e6 {
		return fmt.Sprintf("%.2f MB/s", bytesPerSec/1e6)
	} else if bytesPerSec >= 1e3 {
		return fmt.Sprintf("%.2f KB/s", bytesPerSec/1e3)
	}
	return fmt.Sprintf("%.2f B/s", bytesPerSec)
}

func (m *Usage) formatFloat(value float64) string {
	return fmt.Sprintf("%.2f%%", value)
}

func (m *Usage) getNetworkStats() (*net.IOCountersStat, error) {
	ioCounters, err := net.IOCounters(false)
	if err != nil {
		return nil, err
	}
	if len(ioCounters) == 0 {
		return nil, fmt.Errorf("no network IO counters found")
	}
	return &ioCounters[0], nil
}


func (m *Usage) SetStatus(st string) {
	if m == nil {
		return
	}
	m.statusMu.Lock()
	if m.tunnelStatus != nil {
		*m.tunnelStatus = st
	}
	m.statusMu.Unlock()
}

func (m *Usage) GetStatus() string {
	if m == nil {
		return ""
	}
	m.statusMu.RLock()
	defer m.statusMu.RUnlock()
	if m.tunnelStatus == nil {
		return ""
	}
	return *m.tunnelStatus
}

func (m *Usage) RecordHeartbeatSent() {
	if m == nil {
		return
	}
	m.hbSent.Add(1)
}

func (m *Usage) RecordHeartbeatRTT(d time.Duration) {
	if m == nil {
		return
	}
	m.hbRecv.Add(1)
	us := d.Microseconds()
	if us < 100 {
		us = 100
	}
	if us > 30_000_000 {
		return
	}
	// Exponential moving average (70% new, 30% previous) for smooth live RTT
	prev := m.rttMicros.Load()
	if prev <= 0 {
		m.rttMicros.Store(us)
	} else {
		m.rttMicros.Store((prev*3 + us*7) / 10)
	}
}

func (m *Usage) GetRTTMs() float64 {
	if m == nil {
		return 0
	}
	us := m.rttMicros.Load()
	if us <= 0 {
		return 0
	}
	return float64(us) / 1000.0
}

func (m *Usage) GetHBLossPct() float64 {
	if m == nil {
		return 0
	}
	sent := m.hbSent.Load()
	recv := m.hbRecv.Load()
	if sent <= 1 || recv >= sent {
		return 0
	}
	// Allow 1 in-flight heartbeat without reporting false loss
	missed := sent - recv
	if missed <= 1 {
		return 0
	}
	pct := (float64(missed-1) / float64(sent)) * 100.0
	if pct > 100 {
		pct = 100
	}
	return pct
}

func (m *Usage) handleHealth(w http.ResponseWriter, r *http.Request) {
	st := m.GetStatus()
	connected := strings.HasPrefix(st, "Connected")
	resp := map[string]any{
		"ok":            true,
		"version":       "v1.3.5",
		"status":        st,
		"connected":     connected,
		"rtt_ms":        float64(int(m.GetRTTMs()*10+0.5)) / 10.0,
		"hb_sent":       m.hbSent.Load(),
		"hb_recv":       m.hbRecv.Load(),
		"hb_loss_pct":   float64(int(m.GetHBLossPct()*10+0.5)) / 10.0,
		"uptime_sec":    int64(time.Since(m.startedAt).Seconds()),
		"traffic_bytes": m.totalTraffic.Load(),
		"goroutines":    runtime.NumGoroutine(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *Usage) handleMetrics(w http.ResponseWriter, r *http.Request) {
	st := m.GetStatus()
	connVal := 0
	if strings.HasPrefix(st, "Connected") {
		connVal = 1
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# TYPE backhaul_info gauge\nbackhaul_info{version=\"v1.3.5\"} 1\n")
	fmt.Fprintf(w, "# TYPE backhaul_connected gauge\nbackhaul_connected %d\n", connVal)
	fmt.Fprintf(w, "# TYPE backhaul_rtt_ms gauge\nbackhaul_rtt_ms %.2f\n", m.GetRTTMs())
	fmt.Fprintf(w, "# TYPE backhaul_hb_loss_ratio gauge\nbackhaul_hb_loss_ratio %.4f\n", m.GetHBLossPct()/100.0)
	fmt.Fprintf(w, "# TYPE backhaul_uptime_seconds gauge\nbackhaul_uptime_seconds %d\n", int64(time.Since(m.startedAt).Seconds()))
	fmt.Fprintf(w, "# TYPE backhaul_traffic_bytes_total counter\nbackhaul_traffic_bytes_total %d\n", m.totalTraffic.Load())
	fmt.Fprintf(w, "# TYPE backhaul_goroutines gauge\nbackhaul_goroutines %d\n", runtime.NumGoroutine())
	if m.sniffer {
		perPort := map[int]uint64{}
		m.saveMu.Lock()
		for _, u := range m.getUsageFromFile() {
			perPort[u.Port] += u.Usage
		}
		m.dataStore.Range(func(key, value interface{}) bool {
			if port, ok := key.(int); ok {
				if ctr, ok2 := value.(*atomic.Uint64); ok2 {
					perPort[port] += ctr.Load()
				}
			}
			return true
		})
		m.saveMu.Unlock()
		if len(perPort) > 0 {
			ports := make([]int, 0, len(perPort))
			for p := range perPort {
				ports = append(ports, p)
			}
			sort.Ints(ports)
			fmt.Fprintf(w, "# TYPE backhaul_port_traffic_bytes_total counter\n")
			for _, p := range ports {
				fmt.Fprintf(w, "backhaul_port_traffic_bytes_total{port=\"%d\"} %d\n", p, perPort[p])
			}
		}
	}
}
