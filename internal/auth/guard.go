package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrAdminUnavailable        = errors.New("admin identity service unavailable")
	ErrCircuitOpen             = errors.New("admin circuit breaker open")
	ErrAssistantRelayForbidden = errors.New("assistant relay forbidden for account")
	ErrInvalidAdminResponse    = errors.New("invalid response from admin identity service")
)

// Safe x-dfcode-* headers forwarded to Admin /api/v1/employee/me.
// x-dfcode-device-secret is intentionally excluded.
var allowedForwardedHeaders = map[string]struct{}{
	"x-dfcode-device-id":         {},
	"x-dfcode-device-proof":      {},
	"x-dfcode-device-timestamp":  {},
	"x-dfcode-device-nonce":      {},
	"x-dfcode-seat":              {},
	"x-dfcode-seat-pool":         {},
	"x-dfcode-client-version":    {},
	"x-dfcode-device-name":       {},
	"x-dfcode-device-platform":   {},
	"x-dfcode-device-protection": {},
}

type Proof struct {
	Token   string            `json:"token"`
	Headers map[string]string `json:"headers,omitempty"`
	Label   string            `json:"label,omitempty"`
}

type VerifiedIdentity struct {
	UserID               string
	EmployeeID           string
	OrgID                string
	Name                 string
	DeviceID             string
	AuthGeneration       int
	ProductVersion       int
	RemoteControlVersion int
	HasRemoteControl     bool
	Managed              bool
	IssuedAtSec          int64
}

type AdminRejectedError struct {
	Status  int
	RawBody []byte
}

func (e *AdminRejectedError) Error() string {
	return fmt.Sprintf("admin rejected identity with HTTP %d", e.Status)
}

type AdminGuardOptions struct {
	AdminBaseURL   string
	MaxQPS         float64
	MaxBurst       int
	MaxConcurrency int
	Timeout        time.Duration
	CBThreshold    int
	CBOpenDuration time.Duration
	HTTPClient     *http.Client
	NowFunc        func() time.Time
}

type singleFlightCall struct {
	done chan struct{}
	id   *VerifiedIdentity
	err  error
}

type AdminGuard struct {
	endpoint       string
	httpClient     *http.Client
	timeout        time.Duration
	nowFunc        func() time.Time

	// Global token bucket
	tbMu       sync.Mutex
	rate       float64
	burst      float64
	tokens     float64
	lastRefill time.Time

	// Global concurrency semaphore
	sem chan struct{}

	// Single-flight deduplication by sha256(token + "\x00" + deviceId)
	sfMu     sync.Mutex
	inflight map[string]*singleFlightCall

	// Circuit breaker
	cbMu            sync.Mutex
	cbThreshold     int
	cbOpenDuration  time.Duration
	consecutiveFail int
	openUntil       time.Time
	halfOpenInFlight bool
}

func NewAdminGuard(opts AdminGuardOptions) *AdminGuard {
	base := strings.TrimRight(strings.TrimSpace(opts.AdminBaseURL), "/")
	if base == "" {
		base = "https://user.dfcode.cn"
	}
	maxQPS := opts.MaxQPS
	if maxQPS <= 0 {
		maxQPS = 20
	}
	maxConc := opts.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 4
	}
	burst := opts.MaxBurst
	if burst <= 0 {
		burst = int(math.Ceil(maxQPS))
		if burst > maxConc {
			burst = maxConc
		}
		if burst < 1 {
			burst = 1
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cbThreshold := opts.CBThreshold
	if cbThreshold <= 0 {
		cbThreshold = 3
	}
	cbOpenDuration := opts.CBOpenDuration
	if cbOpenDuration <= 0 {
		cbOpenDuration = 15 * time.Second
	}
	nowFunc := opts.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &AdminGuard{
		endpoint:       base + "/api/v1/employee/me",
		httpClient:     client,
		timeout:        timeout,
		nowFunc:        nowFunc,
		rate:           maxQPS,
		burst:          float64(burst),
		tokens:         float64(burst),
		lastRefill:     nowFunc(),
		sem:            make(chan struct{}, maxConc),
		inflight:       make(map[string]*singleFlightCall),
		cbThreshold:    cbThreshold,
		cbOpenDuration: cbOpenDuration,
	}
}

// CircuitRetryAfter reports whether the circuit breaker is currently open and how many seconds remain.
func (g *AdminGuard) CircuitRetryAfter() (open bool, retryAfterSec int) {
	g.cbMu.Lock()
	defer g.cbMu.Unlock()
	now := g.nowFunc()
	if g.openUntil.IsZero() || !now.Before(g.openUntil) {
		return false, 0
	}
	rem := int(math.Ceil(g.openUntil.Sub(now).Seconds()))
	if rem < 1 {
		rem = 1
	}
	return true, rem
}

func (g *AdminGuard) VerifyProof(ctx context.Context, proof Proof) (*VerifiedIdentity, error) {
	token := strings.TrimSpace(proof.Token)
	if token == "" {
		return nil, &AdminRejectedError{
			Status:  http.StatusUnauthorized,
			RawBody: []byte(`{"error":{"code":"UNAUTHORIZED","message":"missing access token"}}`),
		}
	}

	if open, _ := g.CircuitRetryAfter(); open {
		return nil, ErrCircuitOpen
	}

	deviceID := extractDeviceIDHeader(proof.Headers)
	key := singleFlightKey(token, deviceID)

	g.sfMu.Lock()
	if call, ok := g.inflight[key]; ok {
		g.sfMu.Unlock()
		select {
		case <-call.done:
			return call.id, call.err
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrAdminUnavailable, ctx.Err())
		}
	}
	call := &singleFlightCall{done: make(chan struct{})}
	g.inflight[key] = call
	g.sfMu.Unlock()

	// Run the single-flight request under its own timeout bounded by AdminTimeout,
	// detached from an individual caller's cancellation so other coalesced waiters still benefit.
	reqCtx, cancel := context.WithTimeout(context.Background(), g.timeout)
	go func() {
		defer cancel()
		id, err := g.executeGuarded(reqCtx, token, deviceID, proof.Headers)
		call.id = id
		call.err = err
		close(call.done)

		g.sfMu.Lock()
		if g.inflight[key] == call {
			delete(g.inflight, key)
		}
		g.sfMu.Unlock()
	}()

	select {
	case <-call.done:
		return call.id, call.err
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrAdminUnavailable, ctx.Err())
	}
}

func (g *AdminGuard) executeGuarded(ctx context.Context, token, deviceID string, headers map[string]string) (*VerifiedIdentity, error) {
	isHalfOpen, allowed := g.allowCircuit()
	if !allowed {
		return nil, ErrCircuitOpen
	}
	if isHalfOpen {
		defer g.finishHalfOpen()
	}

	// Enforce global QPS token bucket
	if err := g.waitToken(ctx); err != nil {
		return nil, fmt.Errorf("%w: rate limit wait expired", ErrAdminUnavailable)
	}

	// Enforce global max concurrency semaphore
	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	case <-ctx.Done():
		g.recordFailure()
		return nil, fmt.Errorf("%w: concurrency cap wait expired", ErrAdminUnavailable)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAdminUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if _, ok := allowedForwardedHeaders[lk]; !ok {
			continue
		}
		clean := sanitizeHeaderValue(v)
		if clean != "" {
			req.Header.Set(lk, clean)
		}
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		g.recordFailure()
		return nil, fmt.Errorf("%w: %v", ErrAdminUnavailable, err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		g.recordFailure()
		return nil, fmt.Errorf("%w: read admin response: %v", ErrAdminUnavailable, readErr)
	}

	// 401 / 403 are authoritative identity rejections — Admin itself is healthy.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		g.recordSuccess()
		return nil, &AdminRejectedError{
			Status:  resp.StatusCode,
			RawBody: body,
		}
	}

	// 429 or 5xx indicate Admin overload/outage — trip circuit breaker.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		g.recordFailure()
		return nil, fmt.Errorf("%w: admin HTTP %d", ErrAdminUnavailable, resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		g.recordFailure()
		return nil, fmt.Errorf("%w: unexpected admin HTTP %d", ErrAdminUnavailable, resp.StatusCode)
	}

	g.recordSuccess()
	return parseEmployeeMe(body, token, deviceID)
}

func (g *AdminGuard) allowCircuit() (halfOpen bool, allowed bool) {
	g.cbMu.Lock()
	defer g.cbMu.Unlock()
	now := g.nowFunc()
	if g.openUntil.IsZero() {
		return false, true
	}
	if now.Before(g.openUntil) {
		return false, false
	}
	// Cooldown elapsed: allow a single half-open probe.
	if g.halfOpenInFlight {
		return false, false
	}
	g.halfOpenInFlight = true
	return true, true
}

func (g *AdminGuard) finishHalfOpen() {
	g.cbMu.Lock()
	g.halfOpenInFlight = false
	g.cbMu.Unlock()
}

func (g *AdminGuard) recordSuccess() {
	g.cbMu.Lock()
	g.consecutiveFail = 0
	g.openUntil = time.Time{}
	g.cbMu.Unlock()
}

func (g *AdminGuard) recordFailure() {
	g.cbMu.Lock()
	g.consecutiveFail++
	if g.consecutiveFail >= g.cbThreshold || !g.openUntil.IsZero() {
		g.openUntil = g.nowFunc().Add(g.cbOpenDuration)
	}
	g.cbMu.Unlock()
}

func (g *AdminGuard) waitToken(ctx context.Context) error {
	for {
		wait := g.takeTokenOrWait()
		if wait <= 0 {
			return nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

func (g *AdminGuard) takeTokenOrWait() time.Duration {
	g.tbMu.Lock()
	defer g.tbMu.Unlock()
	now := g.nowFunc()
	elapsed := now.Sub(g.lastRefill).Seconds()
	if elapsed > 0 {
		g.tokens += elapsed * g.rate
		if g.tokens > g.burst {
			g.tokens = g.burst
		}
		g.lastRefill = now
	}
	if g.tokens >= 1.0 {
		g.tokens -= 1.0
		return 0
	}
	deficit := 1.0 - g.tokens
	waitSec := deficit / g.rate
	d := time.Duration(math.Ceil(waitSec * float64(time.Second)))
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

type employeeMeResponse struct {
	ID                  json.RawMessage `json:"id"`
	Name                string          `json:"name"`
	OrgID               string          `json:"orgId"`
	EmployeeID          *string         `json:"employeeId"`
	EmployeeIDAlt       *string         `json:"employee_id"`
	DeviceID            string          `json:"deviceId"`
	AuthGeneration      *int            `json:"authGeneration"`
	Managed             *bool           `json:"managed"`
	ProductVersion      *int            `json:"productVersion"`
	ProductVersionSnake *int            `json:"product_version"`
	ProductVersions     *struct {
		PersonalAgent *int `json:"personalAgent"`
		RemoteControl *int `json:"remoteControl"`
	} `json:"productVersions"`
	Entitlements *struct {
		PersonalAgent *bool `json:"personalAgent"`
		RemoteControl *bool `json:"remoteControl"`
	} `json:"entitlements"`
	Capabilities *struct {
		AssistantRelay     *bool `json:"assistantRelay"`
		StudioRemoteBridge *bool `json:"studioRemoteBridge"`
	} `json:"capabilities"`
}

func parseEmployeeMe(body []byte, verifiedAccessToken, headerDeviceID string) (*VerifiedIdentity, error) {
	var me employeeMeResponse
	if err := json.Unmarshal(body, &me); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAdminResponse, err)
	}

	userID := parseStringOrNumber(me.ID)
	if userID == "" {
		return nil, fmt.Errorf("%w: missing user id", ErrInvalidAdminResponse)
	}

	// Backward-compatible capability & Phase 3 entitlement check:
	// Reject whenever capabilities.assistantRelay, capabilities.studioRemoteBridge,
	// or entitlements.personalAgent is explicitly false (or missing on a managed org).
	// Missing all fields still defaults to allowed for Level 0 Zero-Touch legacy Admin.
	if me.Capabilities != nil {
		if me.Capabilities.AssistantRelay != nil && !*me.Capabilities.AssistantRelay {
			return nil, ErrAssistantRelayForbidden
		}
		if me.Capabilities.StudioRemoteBridge != nil && !*me.Capabilities.StudioRemoteBridge {
			return nil, ErrAssistantRelayForbidden
		}
	}
	if me.Entitlements != nil && me.Entitlements.PersonalAgent != nil && !*me.Entitlements.PersonalAgent {
		return nil, ErrAssistantRelayForbidden
	}
	managed := me.Managed != nil && *me.Managed
	if managed && (me.Entitlements == nil || me.Entitlements.PersonalAgent == nil || !*me.Entitlements.PersonalAgent) {
		return nil, ErrAssistantRelayForbidden
	}

	empID := ""
	if me.EmployeeID != nil && strings.TrimSpace(*me.EmployeeID) != "" {
		empID = strings.TrimSpace(*me.EmployeeID)
	} else if me.EmployeeIDAlt != nil && strings.TrimSpace(*me.EmployeeIDAlt) != "" {
		empID = strings.TrimSpace(*me.EmployeeIDAlt)
	}

	// Admin has already cryptographically verified verifiedAccessToken to return 200 OK.
	// Extract hints if Admin /me didn't serialize them directly.
	jwtDev, jwtAG, jwtPV, jwtRCV := extractAdminJWTHints(verifiedAccessToken)

	deviceID := strings.TrimSpace(headerDeviceID)
	if deviceID == "" {
		deviceID = strings.TrimSpace(me.DeviceID)
	}
	if deviceID == "" {
		deviceID = jwtDev
	}

	authGen := jwtAG
	if me.AuthGeneration != nil && *me.AuthGeneration >= 0 {
		authGen = *me.AuthGeneration
	}

	productVersion := jwtPV
	if me.ProductVersions != nil && me.ProductVersions.PersonalAgent != nil && *me.ProductVersions.PersonalAgent >= 0 {
		productVersion = *me.ProductVersions.PersonalAgent
	} else if me.ProductVersionSnake != nil && *me.ProductVersionSnake >= 0 {
		productVersion = *me.ProductVersionSnake
	} else if me.ProductVersion != nil && *me.ProductVersion >= 0 {
		productVersion = *me.ProductVersion
	}

	remoteControlVersion := jwtRCV
	if me.ProductVersions != nil && me.ProductVersions.RemoteControl != nil && *me.ProductVersions.RemoteControl >= 0 {
		remoteControlVersion = *me.ProductVersions.RemoteControl
	}
	hasRemoteControl := true
	if me.Entitlements != nil && me.Entitlements.RemoteControl != nil {
		hasRemoteControl = *me.Entitlements.RemoteControl
	}

	name := strings.TrimSpace(me.Name)
	if name == "" {
		name = userID
	}

	return &VerifiedIdentity{
		UserID:               userID,
		EmployeeID:           empID,
		OrgID:                strings.TrimSpace(me.OrgID),
		Name:                 name,
		DeviceID:             deviceID,
		AuthGeneration:       authGen,
		ProductVersion:       productVersion,
		RemoteControlVersion: remoteControlVersion,
		HasRemoteControl:     hasRemoteControl,
		Managed:              managed,
	}, nil
}

func parseStringOrNumber(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return strings.TrimSpace(n.String())
	}
	return ""
}

func extractAdminJWTHints(token string) (deviceID string, authGeneration, productVersion, remoteControlVersion int) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) > 16384 {
		return "", 0, 0, 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", 0, 0, 0
	}
	var claims struct {
		DeviceID             string `json:"deviceId"`
		PortalDeviceID       string `json:"portalDeviceId"`
		AuthGeneration       int    `json:"authGeneration"`
		ProductVersion       int    `json:"product_version"`
		RemoteControlVersion int    `json:"remote_control_version"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", 0, 0, 0
	}
	dev := strings.TrimSpace(claims.DeviceID)
	if dev == "" {
		dev = strings.TrimSpace(claims.PortalDeviceID)
	}
	pv := claims.ProductVersion
	if pv < 0 {
		pv = 0
	}
	rcv := claims.RemoteControlVersion
	if rcv < 0 {
		rcv = 0
	}
	return dev, claims.AuthGeneration, pv, rcv
}

func extractDeviceIDHeader(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "x-dfcode-device-id") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sanitizeHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 512 {
		return ""
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}

func singleFlightKey(token, deviceID string) string {
	h := sha256.New()
	h.Write([]byte(token))
	h.Write([]byte{0})
	h.Write([]byte(deviceID))
	return hex.EncodeToString(h.Sum(nil))
}
