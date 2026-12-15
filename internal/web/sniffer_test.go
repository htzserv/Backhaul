package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestUsageHeartbeatMetricsAndHealth(t *testing.T) {
	st := "Connected (REALITYMUX)"
	u := NewDataStore(":0", context.Background(), "", false, &st, logrus.New())
	u.RecordHeartbeatSent()
	u.RecordHeartbeatRTT(24 * time.Millisecond)
	u.RecordHeartbeatSent()
	u.RecordHeartbeatRTT(34 * time.Millisecond)

	if rtt := u.GetRTTMs(); rtt < 20 || rtt > 40 {
		t.Fatalf("unexpected RTT ms: %.2f", rtt)
	}
	if loss := u.GetHBLossPct(); loss != 0 {
		t.Fatalf("expected 0 loss, got %.2f", loss)
	}

	reqH := httptest.NewRequest(http.MethodGet, "/health", nil)
	recH := httptest.NewRecorder()
	u.handleHealth(recH, reqH)
	if recH.Code != http.StatusOK || !strings.Contains(recH.Body.String(), `"rtt_ms"`) || !strings.Contains(recH.Body.String(), `"v1.3.1"`) {
		t.Fatalf("unexpected /health response (%d): %s", recH.Code, recH.Body.String())
	}

	reqM := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recM := httptest.NewRecorder()
	u.handleMetrics(recM, reqM)
	bodyM := recM.Body.String()
	if recM.Code != http.StatusOK || !strings.Contains(bodyM, `backhaul_info{version="v1.3.1"} 1`) || !strings.Contains(bodyM, "backhaul_rtt_ms") {
		t.Fatalf("unexpected /metrics response (%d): %s", recM.Code, bodyM)
	}
}
