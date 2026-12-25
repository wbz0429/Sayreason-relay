package hub

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	CloseCodeHostReplaced  = 4000
	CloseCodeHostOffline   = 4001
	CloseCodeNotFound      = 4004
	CloseCodeSlowConsumer  = 4008
	CloseCodeRelayFull     = 4029
	CloseCodeRevoked       = 4401
)

type PeerConfig struct {
	MaxFrameBytes  int64
	MaxQueueFrames int
	MaxQueueBytes  int
	ReadTimeout    time.Duration
	WriteWait      time.Duration
	PingInterval   time.Duration
}

type PeerIdentity struct {
	Role                 string
	OrgID                string
	UserID               string
	EmployeeID           string
	DeviceID             string
	AuthGeneration       int
	ProductVersion       int
	RemoteControlVersion int
	NoRemoteControl      bool
	IssuedAtSec          int64
	HostID               string
	PeerID               string
	HostNodeID           string // for mobile connected to host on another node
	ExpiresAtMs          int64
}

type Peer struct {
	conn *websocket.Conn
	cfg  PeerConfig
	log  *slog.Logger

	role       string
	orgID      string
	userID     string
	employeeID string
	hostID     string
	peerID     string
	hostNodeID string

	metaMu               sync.RWMutex
	deviceID             string
	authGen              int
	productVersion       int
	remoteControlVersion int
	hasRemoteControl     bool
	issuedAtSec          int64
	expiresAtMs          atomic.Int64

	qMu         sync.Mutex
	queue       [][]byte
	queuedBytes int
	closed      bool
	graceful    bool
	closeCode   int
	closeReason string
	evicted     bool

	notify chan struct{}
	done   chan struct{}

	onMessage func(*Peer, []byte)
	onClose   func(*Peer)
	closeOnce sync.Once
}

func newPeer(
	conn *websocket.Conn,
	id PeerIdentity,
	cfg PeerConfig,
	logger *slog.Logger,
	onMessage func(*Peer, []byte),
	onClose func(*Peer),
) *Peer {
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = 524288
	}
	if cfg.MaxQueueFrames <= 0 {
		cfg.MaxQueueFrames = 256
	}
	if cfg.MaxQueueBytes <= 0 {
		cfg.MaxQueueBytes = 2 * 1024 * 1024
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 90 * time.Second
	}
	if cfg.WriteWait <= 0 {
		cfg.WriteWait = 10 * time.Second
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}

	p := &Peer{
		conn:       conn,
		cfg:        cfg,
		log:        logger,
		role:       id.Role,
		orgID:      id.OrgID,
		userID:     id.UserID,
		employeeID: id.EmployeeID,
		hostID:     id.HostID,
		peerID:     id.PeerID,
		hostNodeID:           id.HostNodeID,
		deviceID:             id.DeviceID,
		authGen:              id.AuthGeneration,
		productVersion:       id.ProductVersion,
		remoteControlVersion: id.RemoteControlVersion,
		hasRemoteControl:     !id.NoRemoteControl,
		issuedAtSec:          id.IssuedAtSec,
		notify:               make(chan struct{}, 1),
		done:       make(chan struct{}),
		onMessage:  onMessage,
		onClose:    onClose,
	}
	p.expiresAtMs.Store(id.ExpiresAtMs)
	return p
}

func (p *Peer) Role() string       { return p.role }
func (p *Peer) OrgID() string      { return p.orgID }
func (p *Peer) UserID() string     { return p.userID }
func (p *Peer) EmployeeID() string { return p.employeeID }
func (p *Peer) HostID() string     { return p.hostID }
func (p *Peer) PeerID() string     { return p.peerID }
func (p *Peer) HostNodeID() string { return p.hostNodeID }
func (p *Peer) Done() <-chan struct{} {
	return p.done
}

func (p *Peer) ExpiresAtMs() int64 {
	return p.expiresAtMs.Load()
}

func (p *Peer) DeviceID() string {
	p.metaMu.RLock()
	defer p.metaMu.RUnlock()
	return p.deviceID
}

func (p *Peer) AuthGeneration() int {
	p.metaMu.RLock()
	defer p.metaMu.RUnlock()
	return p.authGen
}

func (p *Peer) AuthSnapshot() (deviceID string, authGen, productVersion, remoteControlVersion int, hasRemoteControl bool, issuedAtSec int64) {
	p.metaMu.RLock()
	defer p.metaMu.RUnlock()
	return p.deviceID, p.authGen, p.productVersion, p.remoteControlVersion, p.hasRemoteControl, p.issuedAtSec
}

func (p *Peer) UpdateAuth(deviceID string, authGen, productVersion, remoteControlVersion int, hasRemoteControl bool, issuedAtSec int64, expiresAtMs int64) {
	p.metaMu.Lock()
	if deviceID != "" {
		p.deviceID = deviceID
	}
	p.authGen = authGen
	p.productVersion = productVersion
	p.remoteControlVersion = remoteControlVersion
	p.hasRemoteControl = hasRemoteControl
	if issuedAtSec > 0 {
		p.issuedAtSec = issuedAtSec
	}
	p.metaMu.Unlock()
	p.expiresAtMs.Store(expiresAtMs)
}

func (p *Peer) Evicted() bool {
	p.qMu.Lock()
	defer p.qMu.Unlock()
	return p.evicted
}

// Start launches the read and write pump goroutines.
func (p *Peer) Start() {
	go p.writePump()
	go p.readPump()
}

// Send enqueues a text frame without blocking. If the peer exceeds its bounded
// queue (256 frames or 2 MiB), the slow consumer is evicted immediately.
func (p *Peer) Send(payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	p.qMu.Lock()
	if p.closed {
		p.qMu.Unlock()
		return false
	}
	if len(p.queue) >= p.cfg.MaxQueueFrames || p.queuedBytes+len(payload) > p.cfg.MaxQueueBytes {
		p.closed = true
		p.graceful = false
		p.evicted = true
		p.closeCode = CloseCodeSlowConsumer
		p.closeReason = "slow consumer queue overflow"
		p.queue = nil
		p.queuedBytes = 0
		p.signalNotifyLocked()
		p.qMu.Unlock()

		// Abort any stalled TCP write immediately so eviction never blocks.
		p.abortStalledWrite()
		return false
	}

	cp := make([]byte, len(payload))
	copy(cp, payload)
	p.queue = append(p.queue, cp)
	p.queuedBytes += len(cp)
	p.signalNotifyLocked()
	p.qMu.Unlock()
	return true
}

// CloseGraceful flushes already-queued messages (e.g. relay/drain) and then writes a WS Close frame.
func (p *Peer) CloseGraceful(code int, reason string) {
	p.qMu.Lock()
	if p.closed {
		p.qMu.Unlock()
		return
	}
	p.closed = true
	p.graceful = true
	p.closeCode = code
	p.closeReason = clampCloseReason(reason)
	p.signalNotifyLocked()
	p.qMu.Unlock()
}

// ForceClose drops any queued frames, attempts a brief WS Close frame, and tears down the socket.
func (p *Peer) ForceClose(code int, reason string) {
	p.qMu.Lock()
	if p.closed {
		p.qMu.Unlock()
		return
	}
	p.closed = true
	p.graceful = false
	p.closeCode = code
	p.closeReason = clampCloseReason(reason)
	p.queue = nil
	p.queuedBytes = 0
	p.signalNotifyLocked()
	p.qMu.Unlock()

	// Ensure a stalled peer can't hold the socket open indefinitely.
	go func() {
		select {
		case <-p.done:
		case <-time.After(350 * time.Millisecond):
			_ = p.conn.Close()
		}
	}()
}

func (p *Peer) abortStalledWrite() {
	if nc := p.conn.UnderlyingConn(); nc != nil {
		_ = nc.SetWriteDeadline(time.Now())
	}
	go func() {
		select {
		case <-p.done:
		case <-time.After(200 * time.Millisecond):
			_ = p.conn.Close()
		}
	}()
}

func (p *Peer) signalNotifyLocked() {
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func (p *Peer) finishClose() {
	p.closeOnce.Do(func() {
		p.qMu.Lock()
		if !p.closed {
			p.closed = true
			p.graceful = false
			p.signalNotifyLocked()
		}
		p.qMu.Unlock()
		_ = p.conn.Close()
		if p.onClose != nil {
			p.onClose(p)
		}
	})
}

func (p *Peer) readPump() {
	defer p.finishClose()

	p.conn.SetReadLimit(p.cfg.MaxFrameBytes)
	_ = p.conn.SetReadDeadline(time.Now().Add(p.cfg.ReadTimeout))
	p.conn.SetPongHandler(func(string) error {
		_ = p.conn.SetReadDeadline(time.Now().Add(p.cfg.ReadTimeout))
		return nil
	})

	for {
		msgType, data, err := p.conn.ReadMessage()
		if err != nil {
			if err == websocket.ErrReadLimit {
				p.ForceClose(websocket.CloseMessageTooBig, "frame exceeds max size")
				// Give writePump a brief window to flush the 1009 close frame before closing conn.
				select {
				case <-p.done:
				case <-time.After(150 * time.Millisecond):
				}
			}
			return
		}
		_ = p.conn.SetReadDeadline(time.Now().Add(p.cfg.ReadTimeout))
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}
		if p.onMessage != nil {
			p.onMessage(p, data)
		}
	}
}

func (p *Peer) writePump() {
	ticker := time.NewTicker(p.cfg.PingInterval)
	defer func() {
		ticker.Stop()
		close(p.done)
		p.finishClose()
	}()

	for {
		batch, closed, graceful, closeCode, closeReason := p.dequeueBatch()
		for _, msg := range batch {
			_ = p.conn.SetWriteDeadline(time.Now().Add(p.cfg.WriteWait))
			if err := p.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}

		if closed {
			if graceful {
				// Drain any final messages enqueued right before CloseGraceful.
				for {
					rem, _, _, _, _ := p.dequeueBatch()
					if len(rem) == 0 {
						break
					}
					for _, msg := range rem {
						_ = p.conn.SetWriteDeadline(time.Now().Add(minDuration(p.cfg.WriteWait, 1*time.Second)))
						if err := p.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
							return
						}
					}
				}
			}
			if closeCode != 0 {
				deadline := time.Now().Add(500 * time.Millisecond)
				_ = p.conn.SetWriteDeadline(deadline)
				_ = p.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(closeCode, closeReason))
			}
			return
		}

		select {
		case <-p.notify:
		case <-ticker.C:
			_ = p.conn.SetWriteDeadline(time.Now().Add(p.cfg.WriteWait))
			if err := p.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (p *Peer) dequeueBatch() (batch [][]byte, closed bool, graceful bool, closeCode int, closeReason string) {
	p.qMu.Lock()
	defer p.qMu.Unlock()
	if len(p.queue) > 0 {
		batch = p.queue
		p.queue = nil
		p.queuedBytes = 0
	}
	return batch, p.closed, p.graceful, p.closeCode, p.closeReason
}

func clampCloseReason(reason string) string {
	// RFC 6455 close frame payload limit is 125 bytes (2-byte code + <=123-byte UTF-8 reason).
	if len(reason) <= 120 {
		return reason
	}
	return reason[:120]
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
