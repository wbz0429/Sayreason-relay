package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/auth"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/broker"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/config"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/hub"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/media"
)

const maxJSONBodyBytes = 64 * 1024

type Dependencies struct {
	Config      config.Config
	Signer      *auth.Signer
	Revocations *auth.RevocationStore
	Guard       *auth.AdminGuard
	Broker      broker.Broker
	Hub         *hub.Hub
	Presigner   *media.Presigner // nil when media offload is unconfigured
	Logger      *slog.Logger
}

type Server struct {
	cfg         config.Config
	signer      *auth.Signer
	revocations *auth.RevocationStore
	guard       *auth.AdminGuard
	broker      broker.Broker
	hub         *hub.Hub
	presigner   *media.Presigner
	log         *slog.Logger

	mux      *http.ServeMux
	upgrader websocket.Upgrader
	ready    atomic.Bool
}

func New(deps Dependencies) *Server {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		cfg:         deps.Config,
		signer:      deps.Signer,
		revocations: deps.Revocations,
		guard:       deps.Guard,
		broker:      deps.Broker,
		hub:         deps.Hub,
		presigner:   deps.Presigner,
		log:         logger,
		mux:         http.NewServeMux(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:    4096,
			WriteBufferSize:   4096,
			WriteBufferPool:   &sync.Pool{},
			EnableCompression: false, // explicitly disable permessage-deflate
			CheckOrigin: func(*http.Request) bool {
				return true
			},
		},
	}
	s.ready.Store(true)

	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("POST /v1/ticket", s.handleTicket)
	s.mux.HandleFunc("GET /v1/hosts", s.handleHosts)
	s.mux.HandleFunc("GET /api/v1/employee/assistant-relay/status", s.handleHosts)
	s.mux.HandleFunc("GET /v1/ws", s.handleWS)
	s.mux.HandleFunc("POST /internal/revoke", s.handleInternalRevoke)
	s.mux.HandleFunc("POST /v1/media/presign-put", s.handleMediaPresignPut)
	s.mux.HandleFunc("POST /v1/media/presign-get", s.handleMediaPresignGet)

	return s
}

func (s *Server) Handler() http.Handler {
	return s.corsMiddleware(s.mux)
}

func (s *Server) SetReady(v bool) {
	s.ready.Store(v)
}

func (s *Server) IsReady() bool {
	return s.ready.Load()
}

// GracefulDrain flips /readyz to 503, waits DrainPreDelay, sends relay/drain + 1012 close in batches,
// and waits for active connections to close cleanly.
func (s *Server) GracefulDrain(ctx context.Context) int {
	s.ready.Store(false)
	if s.cfg.DrainPreDelay > 0 {
		timer := time.NewTimer(s.cfg.DrainPreDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	return s.hub.Drain(ctx)
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := strings.TrimSpace(s.cfg.CORSOrigins)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && allowed != "" {
			if allowed == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				for _, item := range strings.Split(allowed, ",") {
					if strings.TrimSpace(item) == origin {
						w.Header().Set("Access-Control-Allow-Origin", origin)
						w.Header().Set("Vary", "Origin")
						break
					}
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": "alive",
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if !s.ready.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":     false,
			"status": "draining",
		})
		return
	}
	hosts, mobiles := s.hub.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"status":  "ready",
		"hosts":   hosts,
		"mobiles": mobiles,
	})
}

type ticketRequest struct {
	Role  string      `json:"role"`
	Proof *auth.Proof `json:"proof,omitempty"`
}

type ticketUserInfo struct {
	ID         string `json:"id"`
	EmployeeID string `json:"employeeId"`
	OrgID      string `json:"orgId"`
	Name       string `json:"name"`
}

type ticketLimits struct {
	MaxInlineFrameBytes int64 `json:"maxInlineFrameBytes"`
	MaxMediaBytes       int64 `json:"maxMediaBytes"`
}

type ticketResponse struct {
	Ticket     string         `json:"ticket"`
	ExpiresAt  int64          `json:"expiresAt"`
	RenewAfter int64          `json:"renewAfter"`
	ShardKey   string         `json:"shardKey"`
	WSURL      string         `json:"wsUrl"`
	User       ticketUserInfo `json:"user"`
	Limits     ticketLimits   `json:"limits"`
}

func (s *Server) handleTicket(w http.ResponseWriter, r *http.Request) {
	var req ticketRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "Invalid JSON request body")
		return
	}
	req.Role = strings.TrimSpace(req.Role)
	if req.Role != "host" && req.Role != "mobile" {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "role must be 'host' or 'mobile'")
		return
	}

	// Check optional existing relay_ticket for grace renewal during Admin outage.
	var graceClaims *auth.TicketClaims
	if existingToken, ok := extractBearer(r); ok {
		if claims, err := s.signer.VerifyWithGrace(existingToken, s.cfg.TicketGraceWindow); err == nil {
			if claims.Role == req.Role && !s.revocations.IsRevoked(claims) {
				graceClaims = claims
			}
		}
	}

	// Fast path when circuit breaker is open: do not touch Admin at all.
	if open, retrySec := s.guard.CircuitRetryAfter(); open {
		if graceClaims != nil {
			s.writeMintedTicket(w, r, *graceClaims, s.cfg.GraceRenewalTTL)
			return
		}
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeError(w, http.StatusServiceUnavailable, "ADMIN_UNAVAILABLE", "Identity service temporarily unavailable, please retry")
		return
	}

	if req.Proof == nil || strings.TrimSpace(req.Proof.Token) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "proof.token is required")
		return
	}

	identity, err := s.guard.VerifyProof(r.Context(), *req.Proof)
	if err != nil {
		var rej *auth.AdminRejectedError
		if errors.As(err, &rej) {
			writeRawAdminError(w, rej.Status, rej.RawBody)
			return
		}
		if errors.Is(err, auth.ErrAssistantRelayForbidden) {
			writeError(w, http.StatusForbidden, "ASSISTANT_RELAY_FORBIDDEN", "当前账号暂未开通数字员工移动端直连通道")
			return
		}
		if errors.Is(err, auth.ErrCircuitOpen) || errors.Is(err, auth.ErrAdminUnavailable) {
			if graceClaims != nil {
				s.writeMintedTicket(w, r, *graceClaims, s.cfg.GraceRenewalTTL)
				return
			}
			_, retrySec := s.guard.CircuitRetryAfter()
			if retrySec < 1 {
				retrySec = 5
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			writeError(w, http.StatusServiceUnavailable, "ADMIN_UNAVAILABLE", "Identity service temporarily unavailable, please retry")
			return
		}
		writeError(w, http.StatusBadGateway, "ADMIN_BAD_RESPONSE", "Invalid response from identity service")
		return
	}

	claims := auth.TicketClaims{
		Sub:  identity.UserID,
		Emp:  identity.EmployeeID,
		Org:  identity.OrgID,
		Dev:  identity.DeviceID,
		Role: req.Role,
		AG:   identity.AuthGeneration,
		Name: identity.Name,
	}
	s.writeMintedTicket(w, r, claims, s.cfg.TicketTTL)
}

func (s *Server) writeMintedTicket(w http.ResponseWriter, r *http.Request, claims auth.TicketClaims, ttl time.Duration) {
	claims.JTI = "" // ensure fresh JTI on every issuance / renewal
	token, expiresAt, renewAfter, err := s.signer.Sign(claims, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TICKET_SIGN_FAILED", "Failed to sign relay ticket")
		return
	}

	resp := ticketResponse{
		Ticket:     token,
		ExpiresAt:  expiresAt,
		RenewAfter: renewAfter,
		ShardKey:   s.signer.ShardKey(claims.Sub),
		WSURL:      s.resolveWSURL(r),
		User: ticketUserInfo{
			ID:         claims.Sub,
			EmployeeID: claims.Emp,
			OrgID:      claims.Org,
			Name:       claims.Name,
		},
		Limits: ticketLimits{
			MaxInlineFrameBytes: s.cfg.MaxFrameBytes,
			MaxMediaBytes:       s.cfg.MaxMediaBytes,
		},
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) resolveWSURL(r *http.Request) string {
	if s.cfg.PublicWSURL != "" {
		return s.cfg.PublicWSURL
	}
	if s.cfg.PublicBaseURL != "" {
		base := strings.TrimRight(s.cfg.PublicBaseURL, "/")
		switch {
		case strings.HasPrefix(base, "https://"):
			return "wss://" + strings.TrimPrefix(base, "https://") + "/v1/ws"
		case strings.HasPrefix(base, "http://"):
			return "ws://" + strings.TrimPrefix(base, "http://") + "/v1/ws"
		case strings.HasPrefix(base, "wss://"), strings.HasPrefix(base, "ws://"):
			if strings.HasSuffix(base, "/v1/ws") {
				return base
			}
			return base + "/v1/ws"
		}
	}
	scheme := "ws"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "wss"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = "relay.dfcode.cn"
		scheme = "wss"
	}
	return scheme + "://" + host + "/v1/ws"
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticateTicket(w, r)
	if !ok {
		return
	}
	status := s.hub.StatusForUser(r.Context(), claims.Sub)
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "SERVER_DRAINING", "Relay server is restarting, please reconnect")
		return
	}

	role := strings.TrimSpace(r.URL.Query().Get("role"))
	if role != "host" && role != "mobile" {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "缺少有效的 role 参数（host/mobile）")
		return
	}

	claims, ok := s.authenticateTicket(w, r)
	if !ok {
		return
	}
	if claims.Role != role {
		writeError(w, http.StatusForbidden, "ROLE_MISMATCH", "Ticket role does not match WebSocket role")
		return
	}

	hostID := strings.TrimSpace(r.URL.Query().Get("hostId"))
	resolution, upgErr := s.hub.CanAcceptUpgrade(r.Context(), role, hostID, claims.Sub)
	if upgErr != nil {
		writeError(w, upgErr.Status, upgErr.Code, upgErr.Message)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.log.Debug("websocket upgrade failed", "err", err)
		return
	}

	s.hub.Attach(conn, hub.PeerIdentity{
		Role:           role,
		UserID:         claims.Sub,
		EmployeeID:     claims.Emp,
		DeviceID:       claims.Dev,
		AuthGeneration: claims.AG,
		HostID:         resolution.HostID,
		PeerID:         resolution.PeerID,
		HostNodeID:     resolution.HostNodeID,
		ExpiresAtMs:    claims.EXP * 1000,
	})
}

type internalRevokeRequest struct {
	UserID            string `json:"userId"`
	DeviceID          string `json:"deviceId,omitempty"`
	MinAuthGeneration *int   `json:"minAuthGeneration,omitempty"`
}

func (s *Server) handleInternalRevoke(w http.ResponseWriter, r *http.Request) {
	if s.cfg.InternalRevokeSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "INTERNAL_SECRET_UNCONFIGURED", "Internal revocation secret is not configured")
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil || len(rawBody) > maxJSONBodyBytes {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "Invalid request body")
		return
	}

	sigHeader := strings.TrimSpace(r.Header.Get("X-Relay-Internal-Signature"))
	sigHeader = strings.TrimPrefix(sigHeader, "sha256=")
	sigBytes, err := hex.DecodeString(sigHeader)
	if err != nil || len(sigBytes) != sha256.Size {
		writeError(w, http.StatusUnauthorized, "INVALID_SIGNATURE", "Missing or invalid X-Relay-Internal-Signature")
		return
	}

	mac := hmac.New(sha256.New, []byte(s.cfg.InternalRevokeSecret))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expected) {
		writeError(w, http.StatusUnauthorized, "INVALID_SIGNATURE", "Invalid X-Relay-Internal-Signature")
		return
	}

	var req internalRevokeRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "Invalid JSON body")
		return
	}
	req.UserID = strings.TrimSpace(req.UserID)
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if req.UserID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "userId is required")
		return
	}

	s.revocations.Revoke(req.UserID, req.DeviceID, req.MinAuthGeneration)
	ev := broker.RevocationEvent{
		UserID:            req.UserID,
		DeviceID:          req.DeviceID,
		MinAuthGeneration: req.MinAuthGeneration,
		RevokedAtMs:       s.signer.Now().UnixMilli(),
	}
	closedCount := s.hub.RevokeLocal(ev)
	if err := s.broker.PublishRevocation(r.Context(), ev); err != nil {
		s.log.Warn("failed to publish revocation to broker", "userId", req.UserID, "err", err)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"closedConnections": closedCount,
	})
}

func (s *Server) handleMediaPresignPut(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticateTicket(w, r)
	if !ok {
		return
	}
	if s.presigner == nil {
		writeError(w, http.StatusNotImplemented, "MEDIA_OFFLOAD_UNCONFIGURED", "Media offload storage is not configured")
		return
	}
	var req media.PresignPutRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "Invalid JSON request body")
		return
	}
	resp, err := s.presigner.PresignPut(claims.Sub, req)
	if err != nil {
		switch {
		case errors.Is(err, media.ErrMediaTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "MEDIA_TOO_LARGE", "Media size exceeds maximum limit")
		case errors.Is(err, media.ErrKeyForbidden):
			writeError(w, http.StatusForbidden, "MEDIA_KEY_FORBIDDEN", "Forbidden media key scope")
		default:
			writeError(w, http.StatusBadRequest, "INVALID_PARAMS", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

type presignGetRequest struct {
	Key string `json:"key"`
}

func (s *Server) handleMediaPresignGet(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticateTicket(w, r)
	if !ok {
		return
	}
	if s.presigner == nil {
		writeError(w, http.StatusNotImplemented, "MEDIA_OFFLOAD_UNCONFIGURED", "Media offload storage is not configured")
		return
	}
	var req presignGetRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", "Invalid JSON request body")
		return
	}
	resp, err := s.presigner.PresignGet(claims.Sub, req.Key)
	if err != nil {
		if errors.Is(err, media.ErrKeyForbidden) {
			writeError(w, http.StatusForbidden, "MEDIA_KEY_FORBIDDEN", "Access to target media key is forbidden")
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_PARAMS", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) authenticateTicket(w http.ResponseWriter, r *http.Request) (*auth.TicketClaims, bool) {
	token, ok := extractBearer(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Missing Authorization Bearer token")
		return nil, false
	}
	claims, err := s.signer.Verify(token)
	if err != nil {
		if errors.Is(err, auth.ErrTokenExpired) {
			writeError(w, http.StatusUnauthorized, "TOKEN_EXPIRED", "Relay ticket expired")
			return nil, false
		}
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid relay ticket")
		return nil, false
	}
	if s.revocations.IsRevoked(claims) {
		writeError(w, http.StatusUnauthorized, "TOKEN_REVOKED", "Relay session has been revoked")
		return nil, false
	}
	return claims, true
}

func extractBearer(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(raw) < 7 || !strings.EqualFold(raw[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(raw[7:])
	return tok, tok != ""
}

func decodeJSONBody(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxJSONBodyBytes {
		return errors.New("invalid body size")
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func writeRawAdminError(w http.ResponseWriter, status int, rawBody []byte) {
	trimmed := strings.TrimSpace(string(rawBody))
	if trimmed != "" && json.Valid([]byte(trimmed)) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(trimmed))
		return
	}
	code := "UNAUTHORIZED"
	if status == http.StatusForbidden {
		code = "FORBIDDEN"
	}
	writeError(w, status, code, "Identity verification rejected by admin")
}
