package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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

const (
	BackchannelLogoutEvent   = "http://schemas.openid.net/event/backchannel-logout"
	PolicyChangedEventSuffix = "/events/policy-changed"
	ProductPersonalAgent     = "personalAgent"
	ProductRemoteControl     = "remoteControl"
	LogoutKindAccount        = "account"
	LogoutKindDevice         = "device"
	LogoutKindProduct        = "product"
	defaultJWKSCacheTTL      = 5 * time.Minute
	defaultJWKSMinRefresh    = 10 * time.Second
	defaultJWKSClockSkew     = 30 * time.Second
	maxLogoutAge             = 300 * time.Second
	maxLogoutFuture          = 60 * time.Second
	maxJWKSBodyBytes         = 256 * 1024
	maxJWTLength             = 16384
	maxSafeInt64       int64 = (1 << 53) - 1
)

func PolicyChangedEvent(issuer string) string {
	return normalizeIssuer(issuer) + PolicyChangedEventSuffix
}

var (
	ErrJWKSUnavailable = errors.New("admin jwks unavailable")
	ErrJWTInvalid      = errors.New("admin jwt invalid")
	ErrJWTExpired      = errors.New("admin jwt expired")
	ErrJWTScopeDenied  = errors.New("admin jwt missing required scope")
)

type JWKSVerifierOptions struct {
	JWKSURL            string
	Issuer             string
	Audience           string
	CacheTTL           time.Duration
	MinRefreshInterval time.Duration
	ClockSkew          time.Duration
	HTTPClient         *http.Client
	NowFunc            func() time.Time
}

type LogoutClaims struct {
	Kind            string
	Sub             string
	OrgID           string
	JTI             string
	IAT             int64
	AuthGen         *int
	RevokedDeviceID string
	Product         string
	ProductVersion  *int
}

type cachedJWK struct {
	kid string
	pub ed25519.PublicKey
}

type jwksFlight struct {
	done chan struct{}
	err  error
}

type JWKSVerifier struct {
	jwksURL            string
	issuer             string
	audience           string
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	clockSkew          time.Duration
	httpClient         *http.Client
	nowFunc            func() time.Time

	mu          sync.RWMutex
	keys        []cachedJWK
	keysByKid   map[string]ed25519.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	inflight    *jwksFlight
}

func NewJWKSVerifier(opts JWKSVerifierOptions) (*JWKSVerifier, error) {
	jwksURL := strings.TrimSpace(opts.JWKSURL)
	if jwksURL == "" {
		return nil, errors.New("JWKSURL is required")
	}
	issuer := normalizeIssuer(opts.Issuer)
	if issuer == "" {
		return nil, errors.New("Issuer is required")
	}
	aud := strings.TrimSpace(opts.Audience)
	if aud == "" {
		aud = "assistant-relay"
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultJWKSCacheTTL
	}
	minRefresh := opts.MinRefreshInterval
	if minRefresh <= 0 {
		minRefresh = defaultJWKSMinRefresh
	}
	skew := opts.ClockSkew
	if skew <= 0 {
		skew = defaultJWKSClockSkew
	}
	nowFunc := opts.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &JWKSVerifier{
		jwksURL:            jwksURL,
		issuer:             issuer,
		audience:           aud,
		cacheTTL:           cacheTTL,
		minRefreshInterval: minRefresh,
		clockSkew:          skew,
		httpClient:         client,
		nowFunc:            nowFunc,
		keysByKid:          make(map[string]ed25519.PublicKey),
	}, nil
}

// LooksLikeEdDSAJWT inspects the unverified JWT header to distinguish an EdDSA Admin JWT
// from an opaque token or Relay self-signed ticket (used in hybrid mode routing).
func LooksLikeEdDSAJWT(token string) bool {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || len(token) > maxJWTLength {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return false
	}
	if hdr.Alg != "EdDSA" {
		return false
	}
	if hdr.Typ == TicketTyp || hdr.Typ == SayreasonTicketTyp {
		return false
	}
	return true
}

func (v *JWKSVerifier) VerifyServiceToken(ctx context.Context, rawToken, role, clientKind string) (*VerifiedIdentity, error) {
	hdr, payload, err := v.verifyEdDSASignature(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(hdr.Typ, "logout+jwt") || strings.EqualFold(hdr.Typ, TicketTyp) || strings.EqualFold(hdr.Typ, SayreasonTicketTyp) {
		return nil, ErrJWTInvalid
	}
	if _, hasEvents := payload["events"]; hasEvents {
		return nil, ErrJWTInvalid
	}

	nowSec := v.nowFunc().Unix()
	skewSec := int64(v.clockSkew / time.Second)

	if err := v.validateIssuerAndAudience(payload); err != nil {
		return nil, err
	}

	exp, ok := jsonInt64(payload["exp"])
	if !ok || exp <= 0 {
		return nil, ErrJWTInvalid
	}
	if nowSec > exp+skewSec {
		return nil, ErrJWTExpired
	}
	if rawNbf, hasNbf := payload["nbf"]; hasNbf {
		nbf, ok := jsonInt64(rawNbf)
		if !ok {
			return nil, ErrJWTInvalid
		}
		if nowSec+skewSec < nbf {
			return nil, ErrJWTInvalid
		}
	}
	var iatSec int64
	if rawIat, hasIat := payload["iat"]; hasIat {
		iat, ok := jsonInt64(rawIat)
		if !ok || iat < 0 {
			return nil, ErrJWTInvalid
		}
		iatSec = iat
	}

	sub := jsonString(payload["sub"])
	orgID := jsonString(payload["org_id"])
	if orgID == "" {
		orgID = jsonString(payload["orgId"])
	}
	if sub == "" || orgID == "" {
		return nil, ErrJWTInvalid
	}

	// Scope 3 contract: personal assistant relay is forbidden for guests or accounts lacking personalAgent entitlement.
	for _, guestKey := range []string{"is_guest", "isGuest"} {
		if rawGuest, exists := payload[guestKey]; exists {
			isGuest, ok := jsonBool(rawGuest)
			if !ok {
				return nil, ErrJWTInvalid
			}
			if isGuest {
				return nil, ErrAssistantRelayForbidden
			}
		}
	}

	scopes := parseJWTScopes(payload)
	if !scopeAllowsRole(scopes, role, clientKind) {
		return nil, ErrJWTScopeDenied
	}

	rawEnt, hasEnt := payload["entitlements"]
	_, hasEntScope := scopes["entitlements"]
	hasRemoteControl := true
	if hasEnt || hasEntScope {
		ent, ok := rawEnt.(map[string]any)
		if !ok {
			return nil, ErrJWTInvalid
		}
		paAllowed, paExists := jsonBool(ent["personalAgent"])
		arAllowed, arExists := jsonBool(ent["assistantRelay"])
		if (paExists && !paAllowed) || (arExists && !arAllowed) {
			return nil, ErrAssistantRelayForbidden
		}
		if !((paExists && paAllowed) || (arExists && arAllowed)) {
			return nil, ErrAssistantRelayForbidden
		}
		if rcRaw, exists := ent["remoteControl"]; exists {
			rcAllowed, ok := jsonBool(rcRaw)
			if !ok {
				return nil, ErrJWTInvalid
			}
			hasRemoteControl = rcAllowed
		}
	}

	empID := jsonString(payload["employee_id"])
	if empID == "" {
		empID = jsonString(payload["employeeId"])
	}
	name := jsonString(payload["name"])
	if name == "" {
		name = sub
	}
	devID := jsonString(payload["device_id"])
	if devID == "" {
		devID = jsonString(payload["deviceId"])
	}
	authGen := 0
	if ag, ok := jsonExactInt64(payload["auth_gen"]); ok && ag >= 0 {
		authGen = int(ag)
	} else if ag, ok := jsonExactInt64(payload["authGeneration"]); ok && ag >= 0 {
		authGen = int(ag)
	}
	productVersion := 0
	if rawPV, hasPV := payload["product_version"]; hasPV {
		pv, ok := jsonExactInt64(rawPV)
		if !ok || pv < 0 {
			return nil, ErrJWTInvalid
		}
		productVersion = int(pv)
	}
	remoteControlVersion := 0
	if rawRCV, hasRCV := payload["remote_control_version"]; hasRCV {
		rcv, ok := jsonExactInt64(rawRCV)
		if !ok || rcv < 0 {
			return nil, ErrJWTInvalid
		}
		remoteControlVersion = int(rcv)
	}

	return &VerifiedIdentity{
		UserID:               sub,
		EmployeeID:           empID,
		OrgID:                orgID,
		Name:                 name,
		DeviceID:             devID,
		AuthGeneration:       authGen,
		ProductVersion:       productVersion,
		RemoteControlVersion: remoteControlVersion,
		HasRemoteControl:     hasRemoteControl,
		IssuedAtSec:          iatSec,
	}, nil
}

func (v *JWKSVerifier) VerifyLogoutToken(ctx context.Context, rawToken string) (*LogoutClaims, error) {
	hdr, payload, err := v.verifyEdDSASignature(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(hdr.Typ), "logout+jwt") {
		return nil, ErrJWTInvalid
	}
	if _, hasNonce := payload["nonce"]; hasNonce {
		return nil, ErrJWTInvalid
	}
	for _, forbidden := range []string{"scope", "scopes", "scp"} {
		if _, exists := payload[forbidden]; exists {
			return nil, ErrJWTInvalid
		}
	}
	events, ok := payload["events"].(map[string]any)
	if !ok || len(events) != 1 {
		return nil, ErrJWTInvalid
	}

	if err := v.validateIssuerAndAudience(payload); err != nil {
		return nil, err
	}

	_, hasBackchannel := events[BackchannelLogoutEvent].(map[string]any)
	_, hasPolicyChanged := events[PolicyChangedEvent(v.issuer)].(map[string]any)
	if hasBackchannel == hasPolicyChanged {
		// Reject tokens with neither event or ambiguous dual-event tokens.
		return nil, ErrJWTInvalid
	}

	nowSec := v.nowFunc().Unix()
	skewSec := int64(v.clockSkew / time.Second)
	iat, ok := jsonInt64(payload["iat"])
	if !ok || iat <= 0 {
		return nil, ErrJWTInvalid
	}
	if nowSec-iat > int64(maxLogoutAge/time.Second) || iat-nowSec > int64(maxLogoutFuture/time.Second) {
		return nil, ErrJWTExpired
	}
	if rawExp, hasExp := payload["exp"]; hasExp {
		exp, ok := jsonInt64(rawExp)
		if !ok || exp <= 0 {
			return nil, ErrJWTInvalid
		}
		if nowSec > exp+skewSec {
			return nil, ErrJWTExpired
		}
	}

	sub := jsonString(payload["sub"])
	jti := jsonString(payload["jti"])
	orgID := jsonString(payload["org_id"])
	if orgID == "" {
		orgID = jsonString(payload["orgId"])
	}
	// Require org_id on back-channel logout / policy-changed tokens so revocation can never wildcard across tenants.
	if sub == "" || jti == "" || orgID == "" {
		return nil, ErrJWTInvalid
	}

	if hasPolicyChanged {
		for _, forbidden := range []string{"auth_gen", "authGeneration", "revoked_device_id", "revokedDeviceId"} {
			if _, exists := payload[forbidden]; exists {
				return nil, ErrJWTInvalid
			}
		}
		product := jsonString(payload["product"])
		if product != ProductPersonalAgent && product != ProductRemoteControl {
			return nil, ErrJWTInvalid
		}
		rawPV, hasPV := payload["product_version"]
		if !hasPV {
			return nil, ErrJWTInvalid
		}
		pv, ok := jsonExactInt64(rawPV)
		if !ok || pv < 1 || pv >= maxSafeInt64 || pv >= int64(math.MaxInt) {
			return nil, ErrJWTInvalid
		}
		pvVal := int(pv)
		return &LogoutClaims{
			Kind:           LogoutKindProduct,
			Sub:            sub,
			OrgID:          orgID,
			JTI:            jti,
			IAT:            iat,
			Product:        product,
			ProductVersion: &pvVal,
		}, nil
	}

	for _, forbidden := range []string{"product", "product_version"} {
		if _, exists := payload[forbidden]; exists {
			return nil, ErrJWTInvalid
		}
	}
	revokedDevice := jsonString(payload["revoked_device_id"])
	if revokedDevice == "" {
		revokedDevice = jsonString(payload["revokedDeviceId"])
	}
	var authGenPtr *int
	for _, agKey := range []string{"auth_gen", "authGeneration"} {
		if rawAG, exists := payload[agKey]; exists {
			ag, ok := jsonExactInt64(rawAG)
			if !ok || ag <= 0 || ag >= maxSafeInt64 || ag >= int64(math.MaxInt) {
				return nil, ErrJWTInvalid
			}
			val := int(ag)
			authGenPtr = &val
			break
		}
	}

	kind := LogoutKindAccount
	if revokedDevice != "" {
		kind = LogoutKindDevice
	}
	return &LogoutClaims{
		Kind:            kind,
		Sub:             sub,
		OrgID:           orgID,
		JTI:             jti,
		IAT:             iat,
		AuthGen:         authGenPtr,
		RevokedDeviceID: revokedDevice,
	}, nil
}

func (v *JWKSVerifier) validateIssuerAndAudience(payload map[string]any) error {
	if v.issuer != "" {
		iss := normalizeIssuer(jsonString(payload["iss"]))
		if iss == "" || iss != v.issuer {
			return ErrJWTInvalid
		}
	}
	if !audienceMatches(payload["aud"], v.audience) {
		return ErrJWTInvalid
	}
	return nil
}

type rawJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func (v *JWKSVerifier) verifyEdDSASignature(ctx context.Context, rawToken string) (rawJWTHeader, map[string]any, error) {
	var hdr rawJWTHeader
	tok := strings.TrimSpace(rawToken)
	if tok == "" || len(tok) > maxJWTLength {
		return hdr, nil, ErrJWTInvalid
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return hdr, nil, ErrJWTInvalid
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return hdr, nil, ErrJWTInvalid
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return hdr, nil, ErrJWTInvalid
	}
	if hdr.Alg != "EdDSA" {
		return hdr, nil, ErrJWTInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return hdr, nil, ErrJWTInvalid
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified, err := v.verifyWithJWKS(ctx, hdr.Kid, signingInput, sig)
	if err != nil {
		return hdr, nil, err
	}
	if !verified {
		return hdr, nil, ErrJWTInvalid
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return hdr, nil, ErrJWTInvalid
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil || payload == nil {
		return hdr, nil, ErrJWTInvalid
	}
	return hdr, payload, nil
}

func (v *JWKSVerifier) verifyWithJWKS(ctx context.Context, kid string, signingInput, sig []byte) (bool, error) {
	if err := v.ensureKeys(ctx, false); err != nil {
		return false, err
	}
	if matched, knownKid := v.matchSignature(kid, signingInput, sig); matched {
		return true, nil
	} else if knownKid {
		// Known kid failed cryptographic verification: never trigger a JWKS refresh or poison cooldown.
		return false, nil
	}
	// Unknown kid (or kid-less token failing current keys): attempt one cooldown-guarded forced refresh.
	if err := v.ensureKeys(ctx, true); err != nil {
		v.mu.RLock()
		hasKeys := len(v.keys) > 0
		v.mu.RUnlock()
		if !hasKeys {
			return false, err
		}
		return false, nil
	}
	matched, _ := v.matchSignature(kid, signingInput, sig)
	return matched, nil
}

func (v *JWKSVerifier) matchSignature(kid string, signingInput, sig []byte) (matched bool, knownKid bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if kid != "" {
		if pub, ok := v.keysByKid[kid]; ok {
			return ed25519.Verify(pub, signingInput, sig), true
		}
		return false, false
	}
	for _, k := range v.keys {
		if ed25519.Verify(k.pub, signingInput, sig) {
			return true, false
		}
	}
	return false, false
}

func (v *JWKSVerifier) ensureKeys(ctx context.Context, force bool) error {
	now := v.nowFunc()
	v.mu.Lock()
	hasKeys := len(v.keys) > 0
	fresh := hasKeys && now.Sub(v.fetchedAt) < v.cacheTTL
	if !force && fresh {
		v.mu.Unlock()
		return nil
	}
	// Always coalesce onto an in-flight refresh BEFORE checking cooldown so concurrent
	// requests during key rotation wait for the newly fetched keys instead of failing 401.
	if v.inflight != nil {
		fl := v.inflight
		v.mu.Unlock()
		select {
		case <-fl.done:
			if fl.err != nil && !force {
				v.mu.RLock()
				hasCached := len(v.keys) > 0
				v.mu.RUnlock()
				if hasCached {
					return nil
				}
			}
			return fl.err
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", ErrJWKSUnavailable, ctx.Err())
		}
	}
	// Throttle both forced and background/cold refreshes during JWKS outages.
	if !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < v.minRefreshInterval {
		v.mu.Unlock()
		if hasKeys {
			return nil
		}
		return ErrJWKSUnavailable
	}
	fl := &jwksFlight{done: make(chan struct{})}
	v.inflight = fl
	v.lastAttempt = now
	v.mu.Unlock()

	fetchCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	keys, err := v.fetchJWKS(fetchCtx)
	cancel()

	v.mu.Lock()
	if err == nil && len(keys) > 0 {
		byKid := make(map[string]ed25519.PublicKey, len(keys))
		for _, k := range keys {
			if k.kid != "" {
				byKid[k.kid] = k.pub
			}
		}
		v.keys = keys
		v.keysByKid = byKid
		v.fetchedAt = v.nowFunc()
	} else if err == nil {
		err = fmt.Errorf("%w: no usable Ed25519 keys in JWKS", ErrJWKSUnavailable)
	}
	fl.err = err
	close(fl.done)
	v.inflight = nil
	hasKeysNow := len(v.keys) > 0
	v.mu.Unlock()

	if err != nil && !force && hasKeysNow {
		// Stale-while-revalidate fallback when JWKS endpoint has a brief hiccup.
		return nil
	}
	return err
}

func (v *JWKSVerifier) fetchJWKS(ctx context.Context) ([]cachedJWK, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d", ErrJWKSUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil || len(body) > maxJWKSBodyBytes {
		return nil, fmt.Errorf("%w: invalid jwks body", ErrJWKSUnavailable)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid jwks json", ErrJWKSUnavailable)
	}
	out := make([]cachedJWK, 0, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		if entry.Kty != "OKP" || entry.Crv != "Ed25519" {
			continue
		}
		if entry.Alg != "" && entry.Alg != "EdDSA" {
			continue
		}
		pubBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(entry.X))
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}
		out = append(out, cachedJWK{
			kid: strings.TrimSpace(entry.Kid),
			pub: ed25519.PublicKey(pubBytes),
		})
	}
	return out, nil
}

func normalizeIssuer(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func audienceMatches(aud any, expected string) bool {
	if expected == "" {
		return true
	}
	switch v := aud.(type) {
	case string:
		return strings.TrimSpace(v) == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) == expected {
				return true
			}
		}
	}
	return false
}

func parseJWTScopes(payload map[string]any) map[string]struct{} {
	scopes := make(map[string]struct{})
	if s, ok := payload["scope"].(string); ok {
		for _, part := range strings.Fields(s) {
			scopes[part] = struct{}{}
		}
	}
	for _, key := range []string{"scopes", "scp"} {
		if arr, ok := payload[key].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					scopes[strings.TrimSpace(s)] = struct{}{}
				}
			}
		}
	}
	return scopes
}

func scopeAllowsRole(scopes map[string]struct{}, role, clientKind string) bool {
	if _, ok := scopes["relay:connect"]; ok {
		return true
	}
	switch role {
	case "host":
		_, ok := scopes["assistant:host"]
		return ok
	case "mobile", "client":
		if strings.EqualFold(strings.TrimSpace(clientKind), "web") {
			_, ok := scopes["assistant:web"]
			return ok
		}
		_, ok := scopes["assistant:mobile"]
		return ok
	default:
		return false
	}
}

func jsonString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func jsonBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func jsonInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func jsonExactInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, false
		}
		if n < -float64(maxSafeInt64) || n > float64(maxSafeInt64) {
			return 0, false
		}
		i := int64(n)
		if i > int64(math.MaxInt) || i < int64(math.MinInt) {
			return 0, false
		}
		return i, true
	case int64:
		if n < -maxSafeInt64 || n > maxSafeInt64 || n > int64(math.MaxInt) || n < int64(math.MinInt) {
			return 0, false
		}
		return n, true
	case int:
		i := int64(n)
		if i < -maxSafeInt64 || i > maxSafeInt64 {
			return 0, false
		}
		return i, true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < -maxSafeInt64 || i > maxSafeInt64 || i > int64(math.MaxInt) || i < int64(math.MinInt) {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}
