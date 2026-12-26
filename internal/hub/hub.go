package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/auth"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/broker"
)

var (
	hostIDRe        = regexp.MustCompile(`^[A-Za-z0-9_.:-]{6,96}$`)
	sessionIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	capabilityKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type StatusResponse struct {
	Online          bool              `json:"online"`
	PreferredHostID *string           `json:"preferredHostId"`
	Hosts           []broker.HostMeta `json:"hosts"`
}

type UpgradeError struct {
	Status  int
	Code    string
	Message string
}

func (e *UpgradeError) Error() string {
	return e.Code + ": " + e.Message
}

type Options struct {
	BrandDisplayName   string
	MaxHostsPerUser    int
	MaxMobilesPerHost  int
	MaxHostsGlobal     int
	PeerConfig         PeerConfig
	DrainBatchSize     int
	DrainBatchInterval time.Duration
	ExpirySweepPeriod  time.Duration
	Signer             *auth.Signer
	Revocations        *auth.RevocationStore
	Broker             broker.Broker
	Logger             *slog.Logger
	NowFunc            func() time.Time
}

type hostRoom struct {
	hostID        string
	orgID         string
	userID        string
	scopeKey      string
	host          *Peer
	meta          broker.HostMeta
	mobiles       map[string]*Peer  // local mobiles connected to this host
	remoteMobiles map[string]string // peerID -> remoteNodeID (multi-node via RedisBroker)
}

type Hub struct {
	opts    Options
	log     *slog.Logger
	nowFunc func() time.Time

	mu             sync.RWMutex
	roomsByUser    map[string]map[string]*hostRoom // scopeKey -> hostID -> room
	scopesByUser   map[string]map[string]struct{}  // userID -> set of scopeKeys (O(1) revocation lookup)
	orphanMobiles  map[string]*Peer                // local mobiles targeting hosts on another node (peerID -> Peer)
	totalLocalHost int
	totalLocalMob  int

	stopOnce sync.Once
	stopCh   chan struct{}
}

func New(opts Options) *Hub {
	if opts.MaxHostsPerUser <= 0 {
		opts.MaxHostsPerUser = 4
	}
	if opts.MaxMobilesPerHost <= 0 {
		opts.MaxMobilesPerHost = 4
	}
	if opts.MaxHostsGlobal <= 0 {
		opts.MaxHostsGlobal = 50000
	}
	if opts.DrainBatchSize <= 0 {
		opts.DrainBatchSize = 200
	}
	if opts.DrainBatchInterval <= 0 {
		opts.DrainBatchInterval = 50 * time.Millisecond
	}
	if opts.ExpirySweepPeriod <= 0 {
		opts.ExpirySweepPeriod = 30 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.NowFunc == nil {
		opts.NowFunc = time.Now
	}
	if strings.TrimSpace(opts.BrandDisplayName) == "" {
		opts.BrandDisplayName = "DFCode"
	}
	if opts.Broker == nil {
		opts.Broker = broker.NewMemoryBroker("local")
	}

	h := &Hub{
		opts:          opts,
		log:           opts.Logger,
		nowFunc:       opts.NowFunc,
		roomsByUser:   make(map[string]map[string]*hostRoom),
		scopesByUser:  make(map[string]map[string]struct{}),
		orphanMobiles: make(map[string]*Peer),
		stopCh:        make(chan struct{}),
	}

	go h.expirySweepLoop()
	return h
}

// StartBrokerSubscription connects Hub handlers to Broker cross-node events & revocations.
func (h *Hub) StartBrokerSubscription(ctx context.Context) error {
	return h.opts.Broker.Subscribe(ctx, h.handleBrokerEvent, h.handleBrokerRevocation)
}

func (h *Hub) Close() {
	h.stopOnce.Do(func() {
		close(h.stopCh)
	})
}

func (h *Hub) Stats() (hosts int, mobiles int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.totalLocalHost, h.totalLocalMob
}

// StatusForUser returns sorted online hosts strictly scoped to bare userID (Phase A compat).
func (h *Hub) StatusForUser(ctx context.Context, userID string) StatusResponse {
	return h.StatusForScope(ctx, "", userID)
}

// StatusForScope returns sorted online hosts strictly scoped to (orgID, userID).
func (h *Hub) StatusForScope(ctx context.Context, orgID, userID string) StatusResponse {
	scopeKey := broker.TenantScope(orgID, userID)
	hostMap := make(map[string]broker.HostMeta)

	// Start with broker records (covers multi-node Redis deployments).
	if recs, err := h.opts.Broker.ListHosts(ctx, scopeKey); err == nil {
		for _, rec := range recs {
			hostMap[rec.Meta.HostID] = rec.Meta.Clone()
		}
	}

	// Overlay local authoritative state.
	h.mu.RLock()
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		for hostID, room := range userRooms {
			if room.host != nil {
				hostMap[hostID] = room.meta.Clone()
			}
		}
	}
	h.mu.RUnlock()

	hosts := make([]broker.HostMeta, 0, len(hostMap))
	for _, meta := range hostMap {
		hosts = append(hosts, meta)
	}
	broker.SortHosts(hosts)

	var preferred *string
	if len(hosts) > 0 {
		id := hosts[0].HostID
		preferred = &id
	}
	return StatusResponse{
		Online:          len(hosts) > 0,
		PreferredHostID: preferred,
		Hosts:           hosts,
	}
}

type UpgradeResolution struct {
	HostID     string
	HostNodeID string // empty if host is on this node
	PeerID     string
}

func (h *Hub) CanAcceptUpgrade(ctx context.Context, role, rawHostID, userID string) (*UpgradeResolution, *UpgradeError) {
	return h.CanAcceptUpgradeForScope(ctx, role, rawHostID, "", userID)
}

func (h *Hub) CanAcceptUpgradeForScope(ctx context.Context, role, rawHostID, orgID, userID string) (*UpgradeResolution, *UpgradeError) {
	wanted := strings.TrimSpace(rawHostID)
	scopeKey := broker.TenantScope(orgID, userID)
	brand := h.opts.BrandDisplayName

	if role == "host" {
		if !hostIDRe.MatchString(wanted) {
			return nil, &UpgradeError{
				Status:  http.StatusBadRequest,
				Code:    "INVALID_HOST_ID",
				Message: "无效的电脑端主机 ID",
			}
		}
		h.mu.RLock()
		userRooms := h.roomsByUser[scopeKey]
		_, exists := userRooms[wanted]
		userHostCount := len(userRooms)
		totalHosts := h.totalLocalHost
		h.mu.RUnlock()

		if !exists {
			if userHostCount >= h.opts.MaxHostsPerUser {
				return nil, &UpgradeError{
					Status:  http.StatusTooManyRequests,
					Code:    "ASSISTANT_HOSTS_LIMIT",
					Message: "当前账号在线电脑数量已达上限",
				}
			}
			if totalHosts >= h.opts.MaxHostsGlobal {
				return nil, &UpgradeError{
					Status:  http.StatusServiceUnavailable,
					Code:    "ASSISTANT_RELAY_CAPACITY",
					Message: "数字员工中继服务当前并发已达上限，请稍后再试",
				}
			}
		}
		return &UpgradeResolution{
			HostID: wanted,
			PeerID: "host",
		}, nil
	}

	// role == "mobile"
	resolvedHostID := wanted
	if resolvedHostID == "" || resolvedHostID == "auto" {
		status := h.StatusForScope(ctx, orgID, userID)
		if status.PreferredHostID == nil {
			return nil, &UpgradeError{
				Status:  http.StatusNotFound,
				Code:    "ASSISTANT_HOST_OFFLINE",
				Message: "电脑端数字员工未在线，请先在电脑上启动 " + brand + " 或飞书桥接",
			}
		}
		resolvedHostID = *status.PreferredHostID
	}

	if !hostIDRe.MatchString(resolvedHostID) {
		return nil, &UpgradeError{
			Status:  http.StatusBadRequest,
			Code:    "INVALID_HOST_ID",
			Message: "无效的电脑端主机 ID",
		}
	}

	// Check local room first.
	h.mu.RLock()
	var localRoom *hostRoom
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		localRoom = userRooms[resolvedHostID]
	}
	if localRoom != nil && localRoom.host != nil {
		mobCount := len(localRoom.mobiles) + len(localRoom.remoteMobiles)
		h.mu.RUnlock()
		if mobCount >= h.opts.MaxMobilesPerHost {
			return nil, &UpgradeError{
				Status:  http.StatusTooManyRequests,
				Code:    "ASSISTANT_RELAY_FULL",
				Message: "当前电脑的数字员工移动端连接数已达上限",
			}
		}
		return &UpgradeResolution{
			HostID: resolvedHostID,
			PeerID: newMobilePeerID(),
		}, nil
	}
	h.mu.RUnlock()

	// Fallback to broker lookup (cross-node host in multi-instance Redis deployments).
	rec, ok, err := h.opts.Broker.GetHost(ctx, scopeKey, resolvedHostID)
	if err != nil || !ok || rec == nil || rec.NodeID == h.opts.Broker.NodeID() {
		return nil, &UpgradeError{
			Status:  http.StatusNotFound,
			Code:    "ASSISTANT_HOST_OFFLINE",
			Message: "目标电脑未在线，请确认电脑上的 " + brand + " 正在运行",
		}
	}
	return &UpgradeResolution{
		HostID:     resolvedHostID,
		HostNodeID: rec.NodeID,
		PeerID:     newMobilePeerID(),
	}, nil
}

// Attach upgrades an accepted WebSocket connection into the Hub and starts its pumps.
func (h *Hub) Attach(conn *websocket.Conn, id PeerIdentity) *Peer {
	peer := newPeer(conn, id, h.opts.PeerConfig, h.log, h.onPeerMessage, h.onPeerClose)

	if id.Role == "host" {
		h.attachHost(peer)
	} else {
		h.attachMobile(peer)
	}

	peer.Start()
	return peer
}

func (h *Hub) attachHost(peer *Peer) {
	nowMs := h.nowFunc().UnixMilli()
	scopeKey := broker.TenantScope(peer.orgID, peer.userID)
	var oldHost *Peer
	var oldMobiles []*Peer
	var meta broker.HostMeta
	var hadRemoteMobiles bool

	h.mu.Lock()
	if h.opts.Revocations != nil {
		dev, ag, pv, rcv, hasRC, iat := peer.AuthSnapshot()
		if h.opts.Revocations.MatchesWithOrgProductAt(peer.orgID, peer.userID, dev, ag, pv, rcv, hasRC, iat) {
			h.mu.Unlock()
			peer.ForceClose(CloseCodeRevoked, "session revoked")
			return
		}
	}
	userRooms, ok := h.roomsByUser[scopeKey]
	if !ok {
		userRooms = make(map[string]*hostRoom)
		h.roomsByUser[scopeKey] = userRooms
	}
	if h.scopesByUser[peer.userID] == nil {
		h.scopesByUser[peer.userID] = make(map[string]struct{})
	}
	h.scopesByUser[peer.userID][scopeKey] = struct{}{}

	if existing, exists := userRooms[peer.hostID]; exists {
		for _, mob := range existing.mobiles {
			oldMobiles = append(oldMobiles, mob)
		}
		h.totalLocalMob -= len(existing.mobiles)
		existing.mobiles = make(map[string]*Peer)
		hadRemoteMobiles = len(existing.remoteMobiles) > 0
		existing.remoteMobiles = make(map[string]string)

		if existing.host != nil && existing.host != peer {
			oldHost = existing.host
		} else if existing.host == nil {
			h.totalLocalHost++
		}
		existing.host = peer
		existing.meta.ConnectedAt = nowMs
		existing.meta.UpdatedAt = nowMs
		meta = existing.meta.Clone()
	} else {
		meta = broker.HostMeta{
			HostID:             peer.hostID,
			HostName:           "我的电脑",
			Platform:           "unknown",
			Source:             "engine",
			EngineVersion:      "",
			AssistantSessionID: nil,
			OwnsAssistant:      false,
			FeishuCoexist:      false,
			ConnectedAt:        nowMs,
			UpdatedAt:          nowMs,
		}
		userRooms[peer.hostID] = &hostRoom{
			hostID:        peer.hostID,
			orgID:         peer.orgID,
			userID:        peer.userID,
			scopeKey:      scopeKey,
			host:          peer,
			meta:          meta,
			mobiles:       make(map[string]*Peer),
			remoteMobiles: make(map[string]string),
		}
		h.totalLocalHost++
	}
	h.mu.Unlock()

	for _, mob := range oldMobiles {
		mob.ForceClose(CloseCodeHostOffline, "电脑端数字员工已重连，正在恢复连接")
	}
	if oldHost != nil {
		oldHost.ForceClose(CloseCodeHostReplaced, "同主机新连接已接管")
	}

	// Notify other nodes if this host took over from another node or had remote mobiles.
	bgCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = h.opts.Broker.RegisterHost(bgCtx, scopeKey, meta)
	if hadRemoteMobiles || oldHost == nil {
		_ = h.opts.Broker.PublishBroadcast(bgCtx, broker.RelayEvent{
			Kind:   broker.EventKindHostReplaced,
			OrgID:  peer.orgID,
			UserID: peer.userID,
			HostID: peer.hostID,
		})
	}
	cancel()

	readyFrame, _ := json.Marshal(map[string]any{
		"type":   "relay/ready",
		"hostId": peer.hostID,
	})
	peer.Send(readyFrame)
}

func (h *Hub) attachMobile(peer *Peer) {
	scopeKey := broker.TenantScope(peer.orgID, peer.userID)
	// Cross-node mobile targeting host on another instance.
	if peer.hostNodeID != "" && peer.hostNodeID != h.opts.Broker.NodeID() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rec, ok, err := h.opts.Broker.GetHost(ctx, scopeKey, peer.hostID)
		if err != nil || !ok || rec == nil {
			cancel()
			peer.ForceClose(CloseCodeNotFound, "电脑端数字员工未在线")
			return
		}

		h.mu.Lock()
		if h.opts.Revocations != nil {
			dev, ag, pv, rcv, hasRC, iat := peer.AuthSnapshot()
			if h.opts.Revocations.MatchesWithOrgProductAt(peer.orgID, peer.userID, dev, ag, pv, rcv, hasRC, iat) {
				h.mu.Unlock()
				cancel()
				peer.ForceClose(CloseCodeRevoked, "session revoked")
				return
			}
		}
		h.orphanMobiles[peer.peerID] = peer
		h.totalLocalMob++
		h.mu.Unlock()

		hostReady, _ := json.Marshal(map[string]any{
			"type": "relay/host_ready",
			"host": rec.Meta,
		})
		peer.Send(hostReady)

		_ = h.opts.Broker.PublishToNode(ctx, peer.hostNodeID, broker.RelayEvent{
			Kind:       broker.EventKindPeerJoined,
			OrgID:      peer.orgID,
			UserID:     peer.userID,
			HostID:     peer.hostID,
			PeerID:     peer.peerID,
			EmployeeID: peer.employeeID,
			DeviceID:   peer.DeviceID(),
		})
		cancel()
		return
	}

	var hostPeer *Peer
	var meta broker.HostMeta
	var rejectCode int
	var rejectReason string

	h.mu.Lock()
	if h.opts.Revocations != nil {
		dev, ag, pv, rcv, hasRC, iat := peer.AuthSnapshot()
		if h.opts.Revocations.MatchesWithOrgProductAt(peer.orgID, peer.userID, dev, ag, pv, rcv, hasRC, iat) {
			h.mu.Unlock()
			peer.ForceClose(CloseCodeRevoked, "session revoked")
			return
		}
	}
	var room *hostRoom
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		room = userRooms[peer.hostID]
	}
	if room == nil || room.host == nil {
		rejectCode = CloseCodeNotFound
		rejectReason = "电脑端数字员工未在线"
	} else if _, exists := room.mobiles[peer.peerID]; !exists && len(room.mobiles)+len(room.remoteMobiles) >= h.opts.MaxMobilesPerHost {
		rejectCode = CloseCodeRelayFull
		rejectReason = "ASSISTANT_RELAY_FULL"
	} else {
		room.mobiles[peer.peerID] = peer
		h.totalLocalMob++
		hostPeer = room.host
		meta = room.meta.Clone()
	}
	h.mu.Unlock()

	if rejectCode != 0 {
		peer.ForceClose(rejectCode, rejectReason)
		return
	}

	hostReady, _ := json.Marshal(map[string]any{
		"type": "relay/host_ready",
		"host": meta,
	})
	peer.Send(hostReady)

	joined := map[string]any{
		"type":       "relay/peer_joined",
		"peerId":     peer.peerID,
		"employeeId": peer.employeeID,
	}
	if dev := peer.DeviceID(); dev != "" {
		joined["deviceId"] = dev
	}
	joinedBytes, _ := json.Marshal(joined)
	hostPeer.Send(joinedBytes)
}

func (h *Hub) onPeerMessage(peer *Peer, data []byte) {
	if peer.role == "mobile" {
		h.handleMobileMessage(peer, data)
		return
	}
	h.handleHostMessage(peer, data)
}

func (h *Hub) handleMobileMessage(peer *Peer, data []byte) {
	// Fast-path edge control frames (relay/ping and relay/reauth) without waking host.
	if len(data) <= 4096 && (bytes.Contains(data, []byte(`"relay/ping"`)) || bytes.Contains(data, []byte(`"relay/reauth"`))) {
		var ctrl struct {
			Type   string `json:"type"`
			TS     *int64 `json:"ts"`
			Ticket string `json:"ticket"`
		}
		if err := json.Unmarshal(data, &ctrl); err == nil {
			switch ctrl.Type {
			case "relay/ping":
				ts := h.nowFunc().UnixMilli()
				if ctrl.TS != nil {
					ts = *ctrl.TS
				}
				pong, _ := json.Marshal(map[string]any{"type": "relay/pong", "ts": ts})
				peer.Send(pong)
				return
			case "relay/reauth":
				h.handleReauth(peer, ctrl.Ticket)
				return
			}
		}
	}

	// Cross-node mobile forwarding.
	if peer.hostNodeID != "" && peer.hostNodeID != h.opts.Broker.NodeID() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.opts.Broker.PublishToNode(ctx, peer.hostNodeID, broker.RelayEvent{
			Kind:    broker.EventKindMobileToHost,
			OrgID:   peer.orgID,
			UserID:  peer.userID,
			HostID:  peer.hostID,
			PeerID:  peer.peerID,
			Payload: string(data),
		})
		cancel()
		return
	}

	scopeKey := broker.TenantScope(peer.orgID, peer.userID)
	h.mu.RLock()
	var hostPeer *Peer
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		if room := userRooms[peer.hostID]; room != nil && room.mobiles[peer.peerID] == peer {
			hostPeer = room.host
		}
	}
	h.mu.RUnlock()

	if hostPeer == nil {
		return
	}

	frame, _ := json.Marshal(struct {
		Type    string `json:"type"`
		PeerID  string `json:"peerId"`
		Payload string `json:"payload"`
	}{
		Type:    "relay/frame",
		PeerID:  peer.peerID,
		Payload: string(data),
	})
	hostPeer.Send(frame)
}

func (h *Hub) handleHostMessage(peer *Peer, data []byte) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return
	}
	var msgType string
	if t, ok := raw["type"]; ok {
		_ = json.Unmarshal(t, &msgType)
	}
	if msgType == "" {
		return
	}

	switch msgType {
	case "relay/ping":
		ts := h.nowFunc().UnixMilli()
		if rawTS, ok := raw["ts"]; ok {
			var parsedTS int64
			if err := json.Unmarshal(rawTS, &parsedTS); err == nil {
				ts = parsedTS
			}
		}
		pong, _ := json.Marshal(map[string]any{"type": "relay/pong", "ts": ts})
		peer.Send(pong)
		return

	case "relay/reauth":
		var ticket string
		if rawTicket, ok := raw["ticket"]; ok {
			_ = json.Unmarshal(rawTicket, &ticket)
		}
		h.handleReauth(peer, ticket)
		return

	case "relay/announce":
		h.handleHostAnnounce(peer, raw)
		return

	case "relay/frame":
		var targetPeerID string
		if rp, ok := raw["peerId"]; ok {
			_ = json.Unmarshal(rp, &targetPeerID)
		}
		targetPeerID = strings.TrimSpace(targetPeerID)
		if targetPeerID == "" {
			return
		}
		rawPayload, hasPayload := raw["payload"]
		if !hasPayload {
			return
		}
		var payload string
		if err := json.Unmarshal(rawPayload, &payload); err != nil {
			return
		}
		h.forwardHostFrame(peer, targetPeerID, payload)
		return

	case "relay/close_peer":
		var targetPeerID string
		if rp, ok := raw["peerId"]; ok {
			_ = json.Unmarshal(rp, &targetPeerID)
		}
		targetPeerID = strings.TrimSpace(targetPeerID)
		if targetPeerID == "" {
			return
		}
		var reason string
		if rr, ok := raw["reason"]; ok {
			_ = json.Unmarshal(rr, &reason)
		}
		h.handleHostClosePeer(peer, targetPeerID, clampCloseReason(reason))
		return
	}
}

func (h *Hub) handleReauth(peer *Peer, ticket string) {
	if h.opts.Signer == nil {
		return
	}
	claims, err := h.opts.Signer.Verify(ticket)
	if err != nil {
		code := "TOKEN_INVALID"
		if errors.Is(err, auth.ErrTokenExpired) {
			code = "TOKEN_EXPIRED"
		}
		errFrame, _ := json.Marshal(map[string]any{
			"type":    "relay/reauth_error",
			"code":    code,
			"message": "invalid or expired relay ticket",
		})
		peer.Send(errFrame)
		return
	}
	peerDev, peerAG, peerPV, peerRCV, peerHasRC, _ := peer.AuthSnapshot()
	newHasRC := claims.HasRemoteControl()
	if claims.Sub != peer.userID || claims.Org != peer.orgID || claims.Role != peer.role ||
		(peerDev != "" && claims.Dev != peerDev) || claims.AG < peerAG || claims.PV < peerPV ||
		(peerHasRC && newHasRC && claims.RCV < peerRCV) {
		errFrame, _ := json.Marshal(map[string]any{
			"type":    "relay/reauth_error",
			"code":    "IDENTITY_MISMATCH",
			"message": "ticket subject, org, device, auth_gen, product_version, or role mismatch",
		})
		peer.Send(errFrame)
		peer.CloseGraceful(CloseCodeRevoked, "reauth identity mismatch")
		return
	}
	if h.opts.Revocations != nil && h.opts.Revocations.IsRevoked(claims) {
		errFrame, _ := json.Marshal(map[string]any{
			"type":    "relay/reauth_error",
			"code":    "TOKEN_REVOKED",
			"message": "session revoked",
		})
		peer.Send(errFrame)
		peer.CloseGraceful(CloseCodeRevoked, "session revoked")
		return
	}

	expiresAtMs := claims.EXP * 1000
	peer.UpdateAuth(claims.Dev, claims.AG, claims.PV, claims.RCV, newHasRC, claims.EffectiveAuthIAT(), expiresAtMs)
	okFrame, _ := json.Marshal(map[string]any{
		"type":      "relay/reauth_ok",
		"expiresAt": expiresAtMs,
	})
	peer.Send(okFrame)
}

func (h *Hub) handleHostAnnounce(peer *Peer, raw map[string]json.RawMessage) {
	scopeKey := broker.TenantScope(peer.orgID, peer.userID)

	// Parse and validate announce fields BEFORE acquiring the global Hub write lock
	// so malicious or oversized payloads cannot stall unrelated tenants.
	hostName, hasHostName := parseClampedString(raw["hostName"], 120, false)
	platform, hasPlatform := parseClampedString(raw["platform"], 40, false)
	source, hasSource := parseClampedString(raw["source"], 40, false)
	brand, hasBrand := "", false
	if v, ok := parseClampedString(raw["brand"], 24, false); ok {
		low := strings.ToLower(v)
		if low == "dfcode" || low == "sayreason" {
			brand = low
			hasBrand = true
		}
	}
	engineVersion, hasEngineVersion := parseClampedString(raw["engineVersion"], 64, true)
	protocolVersion, hasProtocolVersion := 0, false
	if v, ok := parseOptionalIntField(raw["protocolVersion"]); ok && v > 0 && v <= 1000 {
		protocolVersion = v
		hasProtocolVersion = true
	}
	caps, hasCaps := parseCapabilitiesField(raw["capabilities"], 32)
	rawSid, hasAssistantSid := raw["assistantSessionId"]
	var assistantSid *string
	if hasAssistantSid {
		assistantSid = parseOptionalSessionID(rawSid)
	}
	ownsAssistant, hasOwnsAssistant := parseBoolField(raw["ownsAssistant"])
	var ownerEpoch *int64
	if v, ok := parseOptionalInt64Field(raw["ownerEpoch"]); ok && v >= 0 {
		val := v
		ownerEpoch = &val
	}
	var ownerPid *int
	if v, ok := parseOptionalIntField(raw["ownerPid"]); ok && v > 0 {
		val := v
		ownerPid = &val
	}
	feishuCoexist, hasFeishuCoexist := parseBoolField(raw["feishuCoexist"])
	modes, hasModes := parseStringListField(raw["supportedModes"], 8, 32)

	var next broker.HostMeta
	var mobiles []*Peer
	var hasRemote bool

	h.mu.Lock()
	if h.opts.Revocations != nil {
		dev, ag, pv, rcv, hasRC, iat := peer.AuthSnapshot()
		if h.opts.Revocations.MatchesWithOrgProductAt(peer.orgID, peer.userID, dev, ag, pv, rcv, hasRC, iat) {
			h.mu.Unlock()
			peer.ForceClose(CloseCodeRevoked, "session revoked")
			return
		}
	}
	var room *hostRoom
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		room = userRooms[peer.hostID]
	}
	if room == nil || room.host != peer {
		h.mu.Unlock()
		return
	}

	next = room.meta.Clone()
	if hasHostName {
		next.HostName = hostName
	}
	if hasPlatform {
		next.Platform = platform
	}
	if hasSource {
		next.Source = source
	}
	if hasBrand {
		next.Brand = brand
	}
	if hasEngineVersion {
		next.EngineVersion = engineVersion
	}
	if hasProtocolVersion {
		next.ProtocolVersion = protocolVersion
	}
	if hasCaps {
		next.Capabilities = caps
	}
	if hasAssistantSid {
		next.AssistantSessionID = assistantSid
	}
	if hasOwnsAssistant {
		next.OwnsAssistant = ownsAssistant
	}
	if ownerEpoch != nil {
		next.OwnerEpoch = ownerEpoch
	}
	if ownerPid != nil {
		next.OwnerPid = ownerPid
	}
	if hasFeishuCoexist {
		next.FeishuCoexist = feishuCoexist
	}
	if hasModes {
		next.SupportedModes = modes
	}
	next.UpdatedAt = h.nowFunc().UnixMilli()
	room.meta = next.Clone()

	for _, mob := range room.mobiles {
		mobiles = append(mobiles, mob)
	}
	hasRemote = len(room.remoteMobiles) > 0
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = h.opts.Broker.UpdateHost(ctx, scopeKey, next)
	if hasRemote {
		metaCopy := next.Clone()
		_ = h.opts.Broker.PublishBroadcast(ctx, broker.RelayEvent{
			Kind:   broker.EventKindHostUpdated,
			OrgID:  peer.orgID,
			UserID: peer.userID,
			HostID: peer.hostID,
			Host:   &metaCopy,
		})
	}
	cancel()

	updateFrame, _ := json.Marshal(map[string]any{
		"type": "relay/host_updated",
		"host": next,
	})
	for _, mob := range mobiles {
		mob.Send(updateFrame)
	}
}

func (h *Hub) forwardHostFrame(hostPeer *Peer, targetPeerID, payload string) {
	scopeKey := broker.TenantScope(hostPeer.orgID, hostPeer.userID)
	var localMobile *Peer
	var remoteNodeID string

	h.mu.RLock()
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		if room := userRooms[hostPeer.hostID]; room != nil && room.host == hostPeer {
			localMobile = room.mobiles[targetPeerID]
			if localMobile == nil {
				remoteNodeID = room.remoteMobiles[targetPeerID]
			}
		}
	}
	h.mu.RUnlock()

	if localMobile != nil {
		localMobile.Send([]byte(payload))
		return
	}
	if remoteNodeID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.opts.Broker.PublishToNode(ctx, remoteNodeID, broker.RelayEvent{
			Kind:    broker.EventKindHostToMobile,
			OrgID:   hostPeer.orgID,
			UserID:  hostPeer.userID,
			HostID:  hostPeer.hostID,
			PeerID:  targetPeerID,
			Payload: payload,
		})
		cancel()
	}
}

func (h *Hub) handleHostClosePeer(hostPeer *Peer, targetPeerID, reason string) {
	scopeKey := broker.TenantScope(hostPeer.orgID, hostPeer.userID)
	var localMobile *Peer
	var remoteNodeID string

	h.mu.Lock()
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		if room := userRooms[hostPeer.hostID]; room != nil && room.host == hostPeer {
			if mob, ok := room.mobiles[targetPeerID]; ok {
				delete(room.mobiles, targetPeerID)
				h.totalLocalMob--
				localMobile = mob
			} else if nid, ok := room.remoteMobiles[targetPeerID]; ok {
				delete(room.remoteMobiles, targetPeerID)
				remoteNodeID = nid
			}
		}
	}
	h.mu.Unlock()

	if localMobile != nil {
		localMobile.CloseGraceful(websocket.CloseNormalClosure, reason)
		return
	}
	if remoteNodeID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.opts.Broker.PublishToNode(ctx, remoteNodeID, broker.RelayEvent{
			Kind:   broker.EventKindClosePeer,
			OrgID:  hostPeer.orgID,
			UserID: hostPeer.userID,
			HostID: hostPeer.hostID,
			PeerID: targetPeerID,
			Reason: reason,
		})
		cancel()
	}
}

func (h *Hub) onPeerClose(peer *Peer) {
	scopeKey := broker.TenantScope(peer.orgID, peer.userID)
	if peer.role == "host" {
		var mobiles []*Peer
		var removed bool
		var hadRemote bool

		h.mu.Lock()
		if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
			if room := userRooms[peer.hostID]; room != nil && room.host == peer {
				removed = true
				room.host = nil
				h.totalLocalHost--
				for _, mob := range room.mobiles {
					mobiles = append(mobiles, mob)
				}
				h.totalLocalMob -= len(room.mobiles)
				room.mobiles = make(map[string]*Peer)
				hadRemote = len(room.remoteMobiles) > 0
				room.remoteMobiles = make(map[string]string)

				delete(userRooms, peer.hostID)
				if len(userRooms) == 0 {
					delete(h.roomsByUser, scopeKey)
					h.removeUserScopeLocked(peer.userID, scopeKey)
				}
			}
		}
		h.mu.Unlock()

		if removed {
			for _, mob := range mobiles {
				mob.ForceClose(CloseCodeHostOffline, "电脑端数字员工已离线")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = h.opts.Broker.UnregisterHost(ctx, scopeKey, peer.hostID)
			if hadRemote {
				_ = h.opts.Broker.PublishBroadcast(ctx, broker.RelayEvent{
					Kind:   broker.EventKindHostOffline,
					OrgID:  peer.orgID,
					UserID: peer.userID,
					HostID: peer.hostID,
				})
			}
			cancel()
		}
		return
	}

	// role == "mobile"
	if peer.hostNodeID != "" && peer.hostNodeID != h.opts.Broker.NodeID() {
		var wasPresent bool
		h.mu.Lock()
		if cur := h.orphanMobiles[peer.peerID]; cur == peer {
			delete(h.orphanMobiles, peer.peerID)
			h.totalLocalMob--
			wasPresent = true
		}
		h.mu.Unlock()
		if wasPresent {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = h.opts.Broker.PublishToNode(ctx, peer.hostNodeID, broker.RelayEvent{
				Kind:   broker.EventKindPeerLeft,
				OrgID:  peer.orgID,
				UserID: peer.userID,
				HostID: peer.hostID,
				PeerID: peer.peerID,
			})
			cancel()
		}
		return
	}

	var hostPeer *Peer
	h.mu.Lock()
	if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
		if room := userRooms[peer.hostID]; room != nil {
			if cur := room.mobiles[peer.peerID]; cur == peer {
				delete(room.mobiles, peer.peerID)
				h.totalLocalMob--
				hostPeer = room.host
			}
		}
	}
	h.mu.Unlock()

	if hostPeer != nil {
		leftFrame, _ := json.Marshal(map[string]any{
			"type":   "relay/peer_left",
			"peerId": peer.peerID,
		})
		hostPeer.Send(leftFrame)
	}
}

// RevokeLocal closes all locally attached sockets matching the revocation event with close code 4401.
// Mobiles are closed BEFORE hosts so onPeerClose(host) cannot race ahead with 4001 (host offline).
func (h *Hub) RevokeLocal(ev broker.RevocationEvent) int {
	var mobilesToClose []*Peer
	var hostsToClose []*Peer

	h.mu.RLock()
	for scopeKey := range h.scopesByUser[ev.UserID] {
		for _, room := range h.roomsByUser[scopeKey] {
			if ev.OrgID != "" && room.orgID != "" && room.orgID != ev.OrgID {
				continue
			}
			for _, mob := range room.mobiles {
				dev, ag, pv, rcv, hasRC, iat := mob.AuthSnapshot()
				if auth.RuleMatchesWithOrgProductAt(mob.orgID, ev.OrgID, mob.userID, ev.UserID, dev, ev.DeviceID, ag, ev.MinAuthGeneration, pv, rcv, hasRC, ev.Product, ev.MinProductVersion, iat, ev.RevokedAtSec) {
					mobilesToClose = append(mobilesToClose, mob)
				}
			}
			if room.host != nil {
				dev, ag, pv, rcv, hasRC, iat := room.host.AuthSnapshot()
				if auth.RuleMatchesWithOrgProductAt(room.host.orgID, ev.OrgID, room.host.userID, ev.UserID, dev, ev.DeviceID, ag, ev.MinAuthGeneration, pv, rcv, hasRC, ev.Product, ev.MinProductVersion, iat, ev.RevokedAtSec) {
					hostsToClose = append(hostsToClose, room.host)
				}
			}
		}
	}
	for _, mob := range h.orphanMobiles {
		dev, ag, pv, rcv, hasRC, iat := mob.AuthSnapshot()
		if auth.RuleMatchesWithOrgProductAt(mob.orgID, ev.OrgID, mob.userID, ev.UserID, dev, ev.DeviceID, ag, ev.MinAuthGeneration, pv, rcv, hasRC, ev.Product, ev.MinProductVersion, iat, ev.RevokedAtSec) {
			mobilesToClose = append(mobilesToClose, mob)
		}
	}
	h.mu.RUnlock()

	reason := "session revoked"
	if ev.Product != "" {
		reason = "product revoked"
	}
	for _, p := range mobilesToClose {
		p.ForceClose(CloseCodeRevoked, reason)
	}
	for _, p := range hostsToClose {
		p.ForceClose(CloseCodeRevoked, reason)
	}
	return len(mobilesToClose) + len(hostsToClose)
}

func (h *Hub) removeUserScopeLocked(userID, scopeKey string) {
	if scopes := h.scopesByUser[userID]; scopes != nil {
		delete(scopes, scopeKey)
		if len(scopes) == 0 {
			delete(h.scopesByUser, userID)
		}
	}
}

// Drain notifies every active connection with relay/drain (retryAfterMs 200..3000) and closes in staggered batches with 1012.
func (h *Hub) Drain(ctx context.Context) int {
	peers := h.snapshotAllPeers()
	if len(peers) == 0 {
		return 0
	}

	batchSize := h.opts.DrainBatchSize
	interval := h.opts.DrainBatchInterval

	for i := 0; i < len(peers); i += batchSize {
		end := i + batchSize
		if end > len(peers) {
			end = len(peers)
		}
		for _, p := range peers[i:end] {
			retryAfterMs := randomIntRange(200, 3000)
			drainFrame, _ := json.Marshal(map[string]any{
				"type":         "relay/drain",
				"retryAfterMs": retryAfterMs,
				"reason":       "server_restart",
			})
			p.Send(drainFrame)
			p.CloseGraceful(websocket.CloseServiceRestart, "server_restart")
		}
		if end < len(peers) {
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				break
			}
		}
	}

	// Wait for peers to finish flushing 1012 close frames up to ctx deadline.
	for _, p := range peers {
		select {
		case <-p.Done():
		case <-ctx.Done():
			p.ForceClose(websocket.CloseServiceRestart, "server_restart")
		}
	}
	return len(peers)
}

func (h *Hub) snapshotAllPeers() []*Peer {
	h.mu.RLock()
	defer h.mu.RUnlock()
	peers := make([]*Peer, 0, h.totalLocalHost+h.totalLocalMob)
	for _, userRooms := range h.roomsByUser {
		for _, room := range userRooms {
			if room.host != nil {
				peers = append(peers, room.host)
			}
			for _, mob := range room.mobiles {
				peers = append(peers, mob)
			}
		}
	}
	for _, mob := range h.orphanMobiles {
		peers = append(peers, mob)
	}
	return peers
}

func (h *Hub) expirySweepLoop() {
	ticker := time.NewTicker(h.opts.ExpirySweepPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.sweepExpiredPeers()
			if h.opts.Revocations != nil {
				h.opts.Revocations.Sweep()
			}
		}
	}
}

func (h *Hub) sweepExpiredPeers() {
	nowMs := h.nowFunc().UnixMilli()
	peers := h.snapshotAllPeers()
	for _, p := range peers {
		exp := p.ExpiresAtMs()
		if exp > 0 && nowMs > exp {
			p.ForceClose(CloseCodeRevoked, "ticket expired")
		}
	}
}

func (h *Hub) handleBrokerEvent(ev broker.RelayEvent) {
	scopeKey := broker.TenantScope(ev.OrgID, ev.UserID)
	switch ev.Kind {
	case broker.EventKindPeerJoined:
		var hostPeer *Peer
		h.mu.Lock()
		if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
			if room := userRooms[ev.HostID]; room != nil && room.host != nil {
				room.remoteMobiles[ev.PeerID] = ev.FromNode
				hostPeer = room.host
			}
		}
		h.mu.Unlock()
		if hostPeer != nil {
			joined := map[string]any{
				"type":       "relay/peer_joined",
				"peerId":     ev.PeerID,
				"employeeId": ev.EmployeeID,
			}
			if ev.DeviceID != "" {
				joined["deviceId"] = ev.DeviceID
			}
			b, _ := json.Marshal(joined)
			hostPeer.Send(b)
		}

	case broker.EventKindPeerLeft:
		var hostPeer *Peer
		h.mu.Lock()
		if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
			if room := userRooms[ev.HostID]; room != nil {
				delete(room.remoteMobiles, ev.PeerID)
				hostPeer = room.host
			}
		}
		h.mu.Unlock()
		if hostPeer != nil {
			b, _ := json.Marshal(map[string]any{"type": "relay/peer_left", "peerId": ev.PeerID})
			hostPeer.Send(b)
		}

	case broker.EventKindMobileToHost:
		var hostPeer *Peer
		h.mu.RLock()
		if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
			if room := userRooms[ev.HostID]; room != nil {
				hostPeer = room.host
			}
		}
		h.mu.RUnlock()
		if hostPeer != nil {
			b, _ := json.Marshal(struct {
				Type    string `json:"type"`
				PeerID  string `json:"peerId"`
				Payload string `json:"payload"`
			}{
				Type:    "relay/frame",
				PeerID:  ev.PeerID,
				Payload: ev.Payload,
			})
			hostPeer.Send(b)
		}

	case broker.EventKindHostToMobile:
		h.mu.RLock()
		mob := h.orphanMobiles[ev.PeerID]
		if mob != nil && (mob.orgID != ev.OrgID || mob.userID != ev.UserID || mob.hostID != ev.HostID) {
			mob = nil
		}
		h.mu.RUnlock()
		if mob != nil {
			mob.Send([]byte(ev.Payload))
		}

	case broker.EventKindClosePeer:
		h.mu.Lock()
		mob := h.orphanMobiles[ev.PeerID]
		if mob != nil && mob.orgID == ev.OrgID && mob.userID == ev.UserID && mob.hostID == ev.HostID {
			delete(h.orphanMobiles, ev.PeerID)
			h.totalLocalMob--
		} else {
			mob = nil
		}
		h.mu.Unlock()
		if mob != nil {
			mob.CloseGraceful(websocket.CloseNormalClosure, ev.Reason)
		}

	case broker.EventKindHostUpdated:
		if ev.Host == nil {
			return
		}
		b, _ := json.Marshal(map[string]any{
			"type": "relay/host_updated",
			"host": ev.Host,
		})
		h.mu.RLock()
		var targets []*Peer
		for _, mob := range h.orphanMobiles {
			if mob.userID == ev.UserID && mob.orgID == ev.OrgID && mob.hostID == ev.HostID {
				targets = append(targets, mob)
			}
		}
		h.mu.RUnlock()
		for _, mob := range targets {
			mob.Send(b)
		}

	case broker.EventKindHostOffline, broker.EventKindHostReplaced:
		var oldHost *Peer
		var targets []*Peer
		h.mu.Lock()
		if ev.Kind == broker.EventKindHostReplaced {
			if userRooms := h.roomsByUser[scopeKey]; userRooms != nil {
				if room := userRooms[ev.HostID]; room != nil {
					oldHost = room.host
					for _, mob := range room.mobiles {
						targets = append(targets, mob)
					}
					h.totalLocalMob -= len(room.mobiles)
					room.mobiles = make(map[string]*Peer)
					if room.host != nil {
						room.host = nil
						h.totalLocalHost--
					}
					delete(userRooms, ev.HostID)
					if len(userRooms) == 0 {
						delete(h.roomsByUser, scopeKey)
						h.removeUserScopeLocked(ev.UserID, scopeKey)
					}
				}
			}
		}
		for pid, mob := range h.orphanMobiles {
			if mob.userID == ev.UserID && mob.orgID == ev.OrgID && mob.hostID == ev.HostID {
				targets = append(targets, mob)
				delete(h.orphanMobiles, pid)
				h.totalLocalMob--
			}
		}
		h.mu.Unlock()
		for _, mob := range targets {
			mob.ForceClose(CloseCodeHostOffline, "电脑端数字员工已离线")
		}
		if oldHost != nil {
			oldHost.ForceClose(CloseCodeHostReplaced, "同主机新连接已接管")
		}
	}
}

func (h *Hub) handleBrokerRevocation(ev broker.RevocationEvent) {
	if h.opts.Revocations != nil {
		if ev.Product != "" {
			advanced, minPV, persistErr := h.opts.Revocations.RevokeProductWithOrgAtPersist(ev.OrgID, ev.UserID, ev.Product, ev.RevokedProductVersion, ev.RevokedAtSec)
			if persistErr != nil {
				h.log.Warn("failed to persist broker policy-changed revocation", "userId", ev.UserID, "product", ev.Product, "err", persistErr)
			}
			if !advanced && persistErr == nil {
				return
			}
			if ev.MinProductVersion == nil && minPV != nil {
				ev.MinProductVersion = minPV
			}
		} else if !h.opts.Revocations.RevokeWithOrgAt(ev.OrgID, ev.UserID, ev.DeviceID, ev.MinAuthGeneration, ev.RevokedAtSec) {
			return
		}
	}
	h.RevokeLocal(ev)
}

func newMobilePeerID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "m_" + hex.EncodeToString(b[:])
}

func randomIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal-minVal+1)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

func parseClampedString(raw json.RawMessage, maxLen int, allowEmpty bool) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" && !allowEmpty {
		return "", false
	}
	runes := []rune(s)
	if len(runes) > maxLen {
		s = string(runes[:maxLen])
	}
	return s, true
}

func parseOptionalSessionID(raw json.RawMessage) *string {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil
	}
	s = strings.TrimSpace(s)
	if !sessionIDRe.MatchString(s) {
		return nil
	}
	return &s
}

func parseBoolField(raw json.RawMessage) (bool, bool) {
	if len(raw) == 0 {
		return false, false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, false
	}
	return b, true
}

func parseOptionalInt64Field(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return 0, false
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false
	}
	return v, true
}

func parseOptionalIntField(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return 0, false
	}
	var v int
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false
	}
	return v, true
}

func parseStringListField(raw json.RawMessage, maxItems, maxItemLen int) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" || len(s) > maxItemLen {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	return out, true
}

const maxCapabilitiesRawBytes = 8192

func parseCapabilitiesField(raw json.RawMessage, maxItems int) (map[string]bool, bool) {
	if len(raw) == 0 || len(raw) > maxCapabilitiesRawBytes || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, false
	}
	var rawMap map[string]bool
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, false
	}
	if len(rawMap) == 0 {
		return nil, true
	}
	keys := make([]string, 0, len(rawMap))
	for k := range rawMap {
		if !capabilityKeyRe.MatchString(k) {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, false
	}
	sort.Strings(keys)
	out := make(map[string]bool, min(len(keys), maxItems))
	for _, k := range keys {
		if len(out) >= maxItems {
			break
		}
		out[k] = rawMap[k]
	}
	return out, true
}
