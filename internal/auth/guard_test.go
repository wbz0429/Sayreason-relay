package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fakeAdminJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	pl := base64.RawURLEncoding.EncodeToString(b)
	return hdr + "." + pl + ".fakesig"
}

func TestAdminGuardHeaderForwardingAndCapabilities(t *testing.T) {
	var seenHeaders http.Header
	var capMode atomic.Int32 // 0=missing capabilities, 1=assistantRelay:true, 2=assistantRelay:false, 3=401

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/employee/me" {
			http.NotFound(w, r)
			return
		}
		seenHeaders = r.Header.Clone()
		switch capMode.Load() {
		case 0:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "user_1",
				"name":       "Alice",
				"orgId":      "org_1",
				"employeeId": "EMP001",
			})
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "user_1",
				"name":       "Alice",
				"orgId":      "org_1",
				"employeeId": "EMP001",
				"capabilities": map[string]any{
					"assistantRelay": true,
				},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "user_1",
				"name":       "Alice",
				"orgId":      "org_1",
				"employeeId": "EMP001",
				"capabilities": map[string]any{
					"assistantRelay": false,
				},
			})
		case 3:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"DEVICE_REVOKED","message":"revoked"}}`))
		}
	}))
	defer admin.Close()

	guard := NewAdminGuard(AdminGuardOptions{
		AdminBaseURL:   admin.URL,
		MaxQPS:         100,
		MaxConcurrency: 4,
		Timeout:        2 * time.Second,
	})

	tok := fakeAdminJWT(map[string]any{"sub": "user_1", "deviceId": "dev_jwt", "authGeneration": 7})

	// Case 0: missing capabilities treated as allowed (Level 0 Zero-Touch Admin)
	id, err := guard.VerifyProof(context.Background(), Proof{
		Token: tok,
		Headers: map[string]string{
			"x-dfcode-device-id":     "dev_hdr",
			"x-dfcode-device-proof":  "sig123",
			"x-dfcode-seat-pool":     "mobile",
			"x-dfcode-device-secret": "MUST_NOT_FORWARD",
			"x-custom-evil":          "MUST_NOT_FORWARD",
		},
	})
	if err != nil {
		t.Fatalf("expected missing capabilities to succeed, got %v", err)
	}
	if id.UserID != "user_1" || id.EmployeeID != "EMP001" || id.OrgID != "org_1" || id.DeviceID != "dev_hdr" || id.AuthGeneration != 7 {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if seenHeaders.Get("Authorization") != "Bearer "+tok {
		t.Fatalf("missing forwarded Authorization")
	}
	if seenHeaders.Get("x-dfcode-device-proof") != "sig123" || seenHeaders.Get("x-dfcode-seat-pool") != "mobile" {
		t.Fatalf("missing safe x-dfcode-* headers: %+v", seenHeaders)
	}
	if seenHeaders.Get("x-dfcode-device-secret") != "" || seenHeaders.Get("x-custom-evil") != "" {
		t.Fatalf("unsafe headers were forwarded: %+v", seenHeaders)
	}

	// Case 1: explicit true allowed
	capMode.Store(1)
	if _, err := guard.VerifyProof(context.Background(), Proof{Token: tok}); err != nil {
		t.Fatalf("expected assistantRelay=true to succeed, got %v", err)
	}

	// Case 2: explicit false rejected with ErrAssistantRelayForbidden
	capMode.Store(2)
	if _, err := guard.VerifyProof(context.Background(), Proof{Token: tok}); !errors.Is(err, ErrAssistantRelayForbidden) {
		t.Fatalf("expected ErrAssistantRelayForbidden, got %v", err)
	}

	// Case 3: Admin 401 returns AdminRejectedError with exact body and does NOT trip circuit breaker
	capMode.Store(3)
	for i := 0; i < 5; i++ {
		_, err := guard.VerifyProof(context.Background(), Proof{Token: tok})
		var rej *AdminRejectedError
		if !errors.As(err, &rej) || rej.Status != http.StatusUnauthorized {
			t.Fatalf("expected 401 AdminRejectedError, got %v", err)
		}
		if string(rej.RawBody) != `{"error":{"code":"DEVICE_REVOKED","message":"revoked"}}` {
			t.Fatalf("raw body mismatch: %s", string(rej.RawBody))
		}
	}
	if open, _ := guard.CircuitRetryAfter(); open {
		t.Fatal("401 rejections must NOT trip the circuit breaker")
	}
}

func TestAdminGuardSingleFlightConcurrencyAndQPS(t *testing.T) {
	var hits atomic.Int32
	var curInFlight atomic.Int32
	var maxInFlight atomic.Int32

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n := curInFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if n <= prev || maxInFlight.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		curInFlight.Add(-1)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "user_sf", "orgId": "org_1", "name": "SF"})
	}))
	defer admin.Close()

	// 1. Single-flight deduplication: 20 concurrent calls with same token+deviceId -> exactly 1 Admin call!
	guardSF := NewAdminGuard(AdminGuardOptions{
		AdminBaseURL:   admin.URL,
		MaxQPS:         50,
		MaxConcurrency: 4,
		Timeout:        3 * time.Second,
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := guardSF.VerifyProof(context.Background(), Proof{
				Token:   "same-token",
				Headers: map[string]string{"x-dfcode-device-id": "dev_same"},
			})
			if err != nil || id.UserID != "user_sf" {
				t.Errorf("single-flight call failed: id=%+v err=%v", id, err)
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Admin hit via single-flight, got %d", got)
	}

	// 2. Global concurrency cap (MaxConcurrency=2) + QPS cap (MaxQPS=10, MaxBurst=2)
	hits.Store(0)
	maxInFlight.Store(0)
	guardCap := NewAdminGuard(AdminGuardOptions{
		AdminBaseURL:   admin.URL,
		MaxQPS:         10,
		MaxBurst:       2,
		MaxConcurrency: 2,
		Timeout:        5 * time.Second,
	})

	start := time.Now()
	const distinctRequests = 6
	for i := 0; i < distinctRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := guardCap.VerifyProof(context.Background(), Proof{
				Token: fmt.Sprintf("distinct-token-%d", idx),
			})
			if err != nil {
				t.Errorf("request %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	if maxInFlight.Load() > 2 {
		t.Fatalf("concurrency cap violated: maxInFlight=%d > 2", maxInFlight.Load())
	}
	// Burst=2 passes immediately; remaining 4 tokens at 10 QPS require >= 300-400ms
	if elapsed < 300*time.Millisecond {
		t.Fatalf("QPS cap did not pace requests as expected: elapsed=%v", elapsed)
	}
}

func TestAdminGuardCircuitBreakerTripAndRecovery(t *testing.T) {
	var failAdmin atomic.Bool
	failAdmin.Store(true)
	var hits atomic.Int32

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failAdmin.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "user_ok", "orgId": "org_1", "name": "OK"})
	}))
	defer admin.Close()

	var nowMu sync.Mutex
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	guard := NewAdminGuard(AdminGuardOptions{
		AdminBaseURL:   admin.URL,
		MaxQPS:         100,
		MaxBurst:       10,
		MaxConcurrency: 4,
		Timeout:        2 * time.Second,
		CBThreshold:    3,
		CBOpenDuration: 15 * time.Second,
		NowFunc:        getNow,
	})

	// 3 consecutive 503s trip circuit breaker
	for i := 0; i < 3; i++ {
		_, err := guard.VerifyProof(context.Background(), Proof{Token: fmt.Sprintf("t%d", i)})
		if !errors.Is(err, ErrAdminUnavailable) {
			t.Fatalf("call %d expected ErrAdminUnavailable, got %v", i, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 hits to trip breaker, got %d", hits.Load())
	}
	open, retrySec := guard.CircuitRetryAfter()
	if !open || retrySec != 15 {
		t.Fatalf("expected breaker open for 15s, got open=%v retrySec=%d", open, retrySec)
	}

	// While open, calls return ErrCircuitOpen with ZERO hits to Admin!
	_, err := guard.VerifyProof(context.Background(), Proof{Token: "t_blocked"})
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen while tripped, got %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 0 hits while circuit open, got %d", hits.Load())
	}

	// Advance past 15s open window + Admin recovers -> half-open probe succeeds and closes breaker
	advance(16 * time.Second)
	failAdmin.Store(false)
	id, err := guard.VerifyProof(context.Background(), Proof{Token: "t_recover"})
	if err != nil || id.UserID != "user_ok" {
		t.Fatalf("expected recovery after cooldown, id=%+v err=%v", id, err)
	}
	if open, _ := guard.CircuitRetryAfter(); open {
		t.Fatal("expected circuit breaker closed after successful probe")
	}
}
