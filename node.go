package p2pact

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
	"github.com/fxamacker/cbor/v2"
)

const (
	tsSkew      = 2 * time.Minute  // an older handshake start is a replay: drop it
	initEvery   = time.Second      // handshake retry while unanswered
	autoConnect = 30 * time.Second // how often to try known devices without a session
	aliveFor    = 60 * time.Second // a road is alive if something arrived on it within this time
	sessionIdle = 3 * time.Minute
)

// keepaliveGap is how long a live road may stay quiet before a keepalive goes on it; tests
// shorten it.
var keepaliveGap = 25 * time.Second

// probeEvery is how often the direct roads are tried while a session runs over a relay or an
// application road (spec §7); tests shorten it.
var probeEvery = 30 * time.Second

// Handler is a tool method: arguments → result (or *Error). A handler that would wait long
// returns Later instead, so its stream goes on (spec §6).
type Handler func(peer string, args []cbor.RawMessage) ([]any, error)

// Later is what a handler returns to answer its call later (spec §6): the handler's turn on its
// stream ends when it returns, so the stream's next calls and events run (a cancel among them),
// and work runs in a goroutine of its own; what it returns is the call's result or error, sent
// on the call's stream — unless the caller restarted meanwhile. Close does not wait for it.
//
//	n.Handle(1, 1, func(peer string, args []cbor.RawMessage) ([]any, error) {
//		return nil, p2pact.Later(func() ([]any, error) { return runTurn(args) })
//	})
func Later(work func() ([]any, error)) error { return &later{work} }

type later struct{ work func() ([]any, error) }

func (*later) Error() string { return "answered later" }

// Error is a call error (spec §6): a code and a text.
type Error struct {
	Code int
	Text string
}

func (e *Error) Error() string { return e.Text }

// Error codes (spec §6).
const (
	ErrNoMethod   = 1
	ErrBadArgs    = 2
	ErrNotFound   = 3
	ErrForbidden  = 4
	ErrFailed     = 5
	ErrNotDeliver = 6
)

type session struct {
	peer          string
	local, remote uint32
	send, recv    noise.Cipher
	sendN         uint64
	win           window
	lastRecv      time.Time
}

type handshake struct {
	pair   bool
	hs     *noise.HandshakeState
	peer   string  // known device: to whom
	invite *Invite // pairing: their invite (we join) or ours (they join)
	done   chan error
	at     time.Time
	// data that overtook the handshake reply (reordering): run once the session is up
	early []earlyPacket
	// pairing, we respond: the joiner's index from its first packet
	remoteIdx uint32
	// pairing, we join: what we ask to use on the inviting device (spec §2)
	wants []Grant
}

type earlyPacket struct {
	pkt  []byte
	from Endpoint
}

type epState struct {
	ep                 Endpoint
	lastRecv, lastSend time.Time
	session            uint32 // our index of the session its last packet belonged to
}

type peerState struct {
	addr   string
	st     *stream
	eps    map[string]*epState
	lastTS uint64 // timestamp of the last accepted handshake start
	boot   uint32 // the other device's boot id (from the handshake)
	heard  bool   // it knows our boot id: sent us session data or answered our handshake
	// bootOut: the boot id we tell this device instead of the node's (0 — the node's): a pair
	// started afresh after a stall (resetPairLocked); stallAt: when that last happened
	bootOut uint32
	stallAt time.Time
	// dropLog: the last log of each reason for dropped input (dropLocked)
	dropLog  map[string]*dropStat
	lastInit time.Time
	// the direct roads were last tried while the session ran over a relay or an application road
	lastProbe time.Time
	// a punch burst (punch.go): runs until punchUntil; its last keepalives went at punchAt
	punchUntil, punchAt time.Time
	calls               map[uint64]chan callResult
	callID              uint64
	dicts               [][]byte  // its dictionaries (ids), newest first — from its hello and 0.5
	lacks               [][]byte  // it asked us for these, so it lacks them until it announces again
	waiting             []inbound // waiting for a dictionary (spec §5): run in order once it arrives
	// waitSince: when the head of waiting started to wait (maintainLocked unblocks it)
	waitSince time.Time
	fetching  bool
	// askingInfo: our 0.2 info call is on its way (askInfoLocked); askedInfo: when we asked
	askingInfo bool
	askedInfo  time.Time
	tried      [][]byte           // dictionaries of its list we asked it for and did not get
	named      map[string]toolRef // its named tools, from its hello (spec §8)
	fixed      map[int]int        // its tools of the spec, {tool: version} from its hello; nil — no hello yet
	hist       *history           // what we sent it and got from it, to train our dictionary for it
	sysCalls   map[uint64]bool    // our calls of tool 0: their results are not conversation
	queue      []pending          // conversation messages waiting to be learnt (learn.go)
	queued     int
	lastTalk   time.Time
	inbox      map[uint64]*inbox // calls and events waiting for their turn, per stream
	forwards   []string          // the devices it forwards to for us, from its hello (forward.go)
	lastKind   string            // the kind of its road when OnRoute last looked (route.go)
}

type inbound struct {
	msg    []byte
	zip    bool
	stream uint64
}

type callResult struct {
	res []cbor.RawMessage
	err error
}

// Node is a device in the protocol network.
type Node struct {
	ID    *Identity
	Trust *Trust
	Name  string
	dir   string
	// OnEvent receives tool events (except tool 0) from known devices: in the order sent on
	// each stream, one at a time, together with that stream's calls (spec §6).
	OnEvent func(peer string, tool, event int, args []cbor.RawMessage)
	// OnPaired is called after pairing (on either side).
	OnPaired func(p Peer)
	// OnWants is called on the inviting device when a newcomer has paired (spec §2), with what it
	// asks to use (everything, if it did not say): the application shows it to its person and
	// returns what the newcomer is granted, or false to refuse (the newcomer is forgotten). It
	// runs on its own goroutine and may wait for the person; the newcomer can use nothing
	// meanwhile. OnPaired follows when it accepts. nil — the newcomer gets what it asked for.
	OnWants func(p Peer, wants []Grant) (grants []Grant, ok bool)
	// OnAsk is OnWants for the invites made with InviteAsk only: the application asks its
	// person about newcomers that came by those, and nobody else (invites made with Invite
	// still go to OnWants, or grant what the newcomer asked). nil — OnWants decides for them too.
	OnAsk func(p Peer, wants []Grant) (grants []Grant, ok bool)
	// OnGranted is called when a known device tells what we may use of its tools (event 0.6).
	OnGranted func(peer string, grants []Grant)
	// OnHello is called when a known device sends its hello (new session or pairing).
	OnHello func(peer string)
	// OnHeld is called when messages from a device waited too long for a dictionary or its list,
	// or were compressed with a dictionary the sender has dropped since, and were dropped (held — how many): the application can tell the user or resend.
	OnHeld func(peer string, held int)
	// OnGone is called, on a goroutine of its own, when a device we had a session with went out
	// of reach: the connection of the local socket it was heard on ended (the program closed
	// it, exited, a write to it stalled for 10 s, or nothing came on it for 3 minutes) and no
	// other road to it is alive; or the session looked dead — data unacknowledged after four
	// tries and nothing from the device for 10 s. A loss may be told by both. What the
	// application sends the device meanwhile is still queued, as always, and goes if it comes
	// back; OnGone is the sign to stop counting on that.
	OnGone func(peer string)
	// Logf receives the library's diagnostics: a pair started afresh after a stall, incoming
	// parts thrown away (at most once in 10 s for each reason and device, with how many).
	// It runs on a goroutine of its own and must not wait for the Node. nil — log.Printf.
	Logf    func(format string, args ...any)
	onRoute func(peer string, r RouteInfo) // OnRoute (route.go)
	// NoCompression turns compression off for what we send (benchmarks, debugging).
	NoCompression bool
	// NoLearning: do not train our own dictionaries on what we send (spec §5).
	NoLearning bool
	// Kind is what this device is for (KindComputer…), told in pairing and the hello (spec §1).
	Kind int
	// ForwardRate is how many bytes a second we forward in one direction of a pair we forward
	// for (AllowForward); 0 — DefaultForwardRate.
	ForwardRate int

	vias       map[string]*viaRoad               // roads through forwarders, by forwarder (forward.go)
	fwdBuckets map[string]*fwdBucket             // rate limit per forwarded direction ("from>to")
	forwardTap func(from, to string, pkt []byte) // tests: what we forward
	fwdCount   atomic.Int64
	fwdDropped atomic.Int64

	advertise *Hints
	// hintsSent: our addresses as last announced; hintsAt: when last checked (reannounceLocked)
	hintsSent []byte
	hintsAt   time.Time // announced instead of our own addresses (SetAdvertise)
	// AllowDict decides whether a known device may fetch a dictionary (0.5); nil — all may.
	AllowDict func(peer string, id []byte) bool

	boot uint32
	mu   sync.Mutex
	udp  *UDPRoad
	tcp  *TCPRoad
	loc  *TCPRoad // the local socket road (local.go)
	// localPath: the socket we listen on, or dial
	localPath string
	own       *RelayHint
	ownWS     []string               // WebSocket URLs of our relay, for the hints (SetRelayWS)
	rel       map[string]*RelayRoad  // by server address
	apps      map[*AttachedRoad]bool // roads the application provides (approad.go)
	// paused: the device sleeps (SetPaused): nothing is sent, nothing is taken in
	paused bool
	// observe (punch.go): reflexive — our UDP address as our relay sees it, last heard at
	// obsGot; obsTo — the relay's UDP address, resolved for obsFor; obsAt — the last request;
	// obsSent — requests waiting for their answer, by nonce
	reflexive    string
	obsGot       time.Time
	obsTo        netip.AddrPort
	obsFor       string
	obsResolving bool
	obsAt        time.Time
	obsForce     bool // a forced request waits for its second (observeLocked)
	obsSent      map[[16]byte]observeReq

	sessions map[uint32]*session // by our index
	current  map[string]*session // the best session with a device
	hs       map[uint32]*handshake
	invites  map[string]*Invite // our invites by id (hex)
	// inviteGrants: invites made for programs (PluginInvite) and the grants their install gave
	inviteGrants map[string][]Grant
	// inviteAsk: invites made with InviteAsk (their newcomers go to OnAsk)
	inviteAsk map[string]bool
	// inviteStore: the invites are kept on disk (EnableInviteStore)
	inviteStore bool
	peers       map[string]*peerState
	handlers    map[[2]int]Handler
	// grants (grants.go): methods that check the level themselves, methods marked read
	levelHandlers map[[2]int]LevelHandler
	readMethods   map[[2]int]bool
	toolHandlers  map[int]ToolHandler // one handler for all methods of a tool (HandleToolAll)
	// named tools (tools.go): name → number and back, versions
	names    map[string]int
	numbers  map[int]string
	versions map[int]int
	// aliases (AliasTool): a former name → the tool's name now; grants on either count for both
	aliases map[string]string
	resetAt map[string]time.Time
	dicts   *dictStore

	stop  chan struct{}
	kick  chan struct{} // something was queued: send now, not on the next tick
	train chan struct{} // one dictionary is trained at a time
	wg    sync.WaitGroup
	// inflight counts call and event handlers running (and work answered Later): Close waits
	// for them, but no longer than closeWait. ctx ends when Close starts (Context).
	inflight sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
	// handshakes counts sessions set up (for tests: a network change needs no new one)
	handshakes atomic.Int64
}

// NewNode creates a device with keys and known devices from dir.
func NewNode(dir, name string) (*Node, error) {
	id, err := LoadIdentity(dir)
	if err != nil {
		return nil, err
	}
	n := &Node{ID: id, Trust: LoadTrust(dir), Name: name, dir: dir, boot: binary.BigEndian.Uint32(randBytes(4)),
		rel: map[string]*RelayRoad{}, apps: map[*AttachedRoad]bool{}, sessions: map[uint32]*session{}, current: map[string]*session{},
		hs: map[uint32]*handshake{}, invites: map[string]*Invite{}, inviteGrants: map[string][]Grant{}, inviteAsk: map[string]bool{}, peers: map[string]*peerState{},
		handlers: map[[2]int]Handler{}, levelHandlers: map[[2]int]LevelHandler{}, readMethods: map[[2]int]bool{}, toolHandlers: map[int]ToolHandler{}, names: map[string]int{}, numbers: map[int]string{}, versions: map[int]int{}, aliases: map[string]string{}, resetAt: map[string]time.Time{}, dicts: loadDicts(dir), stop: make(chan struct{}),
		kick: make(chan struct{}, 1), train: make(chan struct{}, 1), vias: map[string]*viaRoad{}, fwdBuckets: map[string]*fwdBucket{}}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	n.Handle(0, 1, func(string, []cbor.RawMessage) ([]any, error) { return []any{}, nil }) // ping
	n.Handle(0, 2, func(peer string, _ []cbor.RawMessage) ([]any, error) { return n.info(peer), nil })
	n.Handle(0, 5, n.dictHandler)
	n.dicts.listedBy = func(d *Dict) bool { // under n.mu, as every change of the store
		ps := n.peers[d.peer]
		return ps != nil && has(ps.dicts, d.ID)
	}
	n.Handle(0, 6, n.grantsHandler)
	return n, nil
}

// ListenUDP opens the main road on an address (":48730", "127.0.0.1:0").
func (n *Node) ListenUDP(addr string) error {
	u, err := listenUDP(addr)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.udp = u
	n.mu.Unlock()
	n.wg.Add(1)
	go func() { defer n.wg.Done(); u.run(n.receive) }()
	return nil
}

// RebindUDP handles a network change (new address or port): listen again and tell known
// devices at once. Sessions stay; no new handshakes (§4.1: a packet finds its session by
// number).
func (n *Node) RebindUDP(addr string) error {
	u, err := listenUDP(addr)
	if err != nil {
		return err
	}
	n.mu.Lock()
	old := n.udp
	n.udp = u
	now := time.Now()
	// the NAT mapping of the old socket is gone: forget it, ask the relay about the new one
	n.setReflexiveLocked(now, "")
	n.obsAt = time.Time{}
	n.observeLocked(now, true)
	for peer, ps := range n.peers {
		for k, e := range ps.eps {
			if old != nil && e.ep.Road == Road(old) {
				delete(ps.eps, k)
				ne := &epState{ep: Endpoint{Road: u, Addr: e.ep.Addr}, lastRecv: e.lastRecv}
				ps.eps[ne.ep.key()] = ne
			}
		}
		if s := n.current[peer]; s != nil && !n.paused {
			n.sendLocked(now, peer, ps, s, keepalive(), true)
		}
	}
	n.mu.Unlock()
	if old != nil {
		old.close()
	}
	n.wg.Add(1)
	go func() { defer n.wg.Done(); u.run(n.receive) }()
	return nil
}

// ListenTCP opens the fallback TCP road on an address; "" — dial only, no listener (a
// phone behind a carrier NAT can still reach a computer).
func (n *Node) ListenTCP(addr string) error {
	t, err := listenTCP(addr, n.receive)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.tcp = t
	n.mu.Unlock()
	return nil
}

// TCP returns the TCP road (nil if not opened).
func (n *Node) TCP() *TCPRoad { return n.tcp }

// UDP returns the UDP road (for tests: loss).
func (n *Node) UDP() *UDPRoad { return n.udp }

// SetRelay sets our relay: used for pairing and pair channels.
func (n *Node) SetRelay(h RelayHint) {
	n.mu.Lock()
	n.own = &h
	n.observeLocked(time.Now(), true)
	if !n.paused { // the invites that came back from the store (EnableInviteStore) wait here too
		for id := range n.invites {
			n.relayLocked(h).join(id, "a")
		}
	}
	n.mu.Unlock()
}

// SetRelayWS tells the WebSocket URLs of our relay (the one given to SetRelay, as browsers
// reach it): they go into the hints, so a browser pairing by our invite finds the same channels.
func (n *Node) SetRelayWS(urls ...string) {
	n.mu.Lock()
	n.ownWS = urls
	n.mu.Unlock()
}

// Start runs the service loop: delivery, retransmission, keepalives, connecting to known
// devices.
func (n *Node) Start() {
	n.wg.Add(1)
	go n.learnLoop()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		slow := time.Now()
		for {
			select {
			case <-n.stop:
				return
			case <-n.kick:
				n.mu.Lock()
				n.pumpLocked(time.Now())
				n.mu.Unlock()
			case now := <-t.C:
				n.mu.Lock()
				n.pumpLocked(now)
				if now.Sub(slow) >= time.Second {
					slow = now
					n.maintainLocked(now)
				}
				n.mu.Unlock()
			}
		}
	}()
}

// closeWait bounds how long Close waits for call and event handlers that ignore Context.
var closeWait = 5 * time.Second

// Close stops the node. A call or event handler running at that moment finishes its turn
// (Context ends, so a handler that waits on something should stop); the calls and events
// queued behind it do not run. Close waits for the handlers in flight, at most closeWait, and
// for the node's own goroutines and callbacks (OnPaired, OnHello, OnGranted).
func (n *Node) Close() {
	n.mu.Lock() // under the lock: SetPaused sees either a running node or a closed one
	close(n.stop)
	n.cancel()
	if n.udp != nil {
		n.udp.close()
	}
	if n.tcp != nil {
		n.tcp.close()
	}
	if n.loc != nil {
		n.loc.close()
	}
	for _, r := range n.rel {
		r.close()
	}
	var apps []*AttachedRoad
	for a := range n.apps {
		apps = append(apps, a)
	}
	n.mu.Unlock()
	for _, a := range apps {
		a.Detach()
	}
	done := make(chan struct{})
	go func() { n.inflight.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(closeWait):
		log.Printf("p2pact: Close: a call or event handler still runs after %v; not waiting for it", closeWait)
	}
	n.wg.Wait()
}

// Context ends when the node closes. A handler that waits (on a process, on another device)
// selects on it, so that Close is not held up.
func (n *Node) Context() context.Context { return n.ctx }

// SetPaused pauses the node (on) or resumes it: for a computer going to sleep, so that nothing
// the node does on the network wakes it. While paused the node sends nothing at all and takes
// in nothing: relay connections close, TCP connections close and new ones are refused (the
// listener stays, so the port and the hints do not change), the UDP socket stays open but
// silent, roads the application attached stay attached but get nothing to send. No
// keepalives, no probes, no reconnects. What the application sends meanwhile is queued and
// calls keep their timeouts. Other devices see a device that is unreachable.
//
// On resume the node speaks first: it rejoins its relay channels, sends a keepalive to every
// device it has a session with (on all its roads) and starts a handshake with every other
// known device, then sends what was queued. Calling it twice with the same value does
// nothing; after Close it does nothing.
func (n *Node) SetPaused(on bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.stop:
		return
	default:
	}
	if n.paused == on {
		return
	}
	n.paused = on
	if n.tcp != nil {
		n.tcp.pause(on)
	}
	if on {
		for _, r := range n.rel {
			r.close()
		}
		for a := range n.apps {
			a.drop()
		}
		return
	}
	now := time.Now()
	n.observeLocked(now, true)
	if n.own != nil {
		for id := range n.invites {
			n.relayLocked(*n.own).join(id, "a")
		}
	}
	for _, p := range n.Trust.List() {
		n.joinPairLocked(&p)
		if ps := n.peerLocked(p.Addr); ps != nil {
			ps.lastInit = time.Time{} // the handshakes below go now, not after autoConnect
		}
	}
	for peer, ps := range n.peers {
		if s := n.current[peer]; s != nil {
			n.sendLocked(now, peer, ps, s, keepalive(), true)
		}
	}
	n.pumpLocked(now)
	n.maintainLocked(now)
}

// Handle registers method tool.method. Calls of one device on one stream run one at a time,
// in the order sent, together with its events there (spec §6); other streams do not wait. A
// handler that waits long returns Later, so that the stream goes on without it.
func (n *Node) Handle(tool, method int, h Handler) {
	n.mu.Lock()
	n.handlers[[2]int{tool, method}] = h
	n.mu.Unlock()
}

// --- pairing ---

// Invite creates an invite valid for ttl; pairing is accepted on all our roads.
func (n *Node) Invite(ttl time.Duration) *Invite {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inviteLocked(ttl, false)
}

func (n *Node) inviteLocked(ttl time.Duration, ask bool) *Invite {
	inv := &Invite{Key: n.ID.Key.Public, Name: n.Name, Secret: randBytes(32), Exp: time.Now().Add(ttl), Hints: n.hintsLocked()}
	n.invites[hexs(inv.ID())] = inv
	if ask {
		n.inviteAsk[hexs(inv.ID())] = true
	}
	if n.own != nil && !n.paused { // paused: joined on resume
		n.relayLocked(*n.own).join(hexs(inv.ID()), "a")
	}
	n.saveInvitesLocked()
	return inv
}

// InviteAsk is Invite for an application that asks its person about each newcomer: whoever
// pairs by it goes to [Node.OnAsk] (spec §2, "Permissions asked"); other invites are
// unaffected.
func (n *Node) InviteAsk(ttl time.Duration) *Invite {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inviteLocked(ttl, true)
}

// Join pairs using an invite, trying all its hints until one answers.
func (n *Node) Join(ctx context.Context, inv *Invite) (Peer, error) {
	return n.JoinWants(ctx, inv, nil)
}

// JoinWants is Join asking for permissions (spec §2, `wants`): what we want to use on the
// inviting device. Its person may narrow it; the result comes back as event 0.6
// ([Node.GrantedBy], OnGranted); until the first 0.6 the device grants us nothing. nil — we
// ask for everything, as between one person's own devices (everything until told).
func (n *Node) JoinWants(ctx context.Context, inv *Invite, wants []Grant) (Peer, error) {
	addr := Address(inv.Key)
	var eps []Endpoint
	n.mu.Lock()
	if n.udp != nil {
		for _, a := range inv.Hints.UDP {
			eps = append(eps, Endpoint{Road: n.udp, Addr: a})
		}
	}
	if n.tcp != nil {
		for _, a := range inv.Hints.TCP {
			eps = append(eps, Endpoint{Road: n.tcp, Addr: a})
		}
	}
	var rel *RelayRoad
	if inv.Hints.Relay != nil {
		rel = n.relayLocked(*inv.Hints.Relay)
		defer rel.leave(hexs(inv.ID()))
		eps = append(eps, Endpoint{Road: rel, Addr: hexs(inv.ID())})
	}
	if n.loc != nil && n.localPath != "" { // a device on this computer, over its socket
		eps = append(eps, Endpoint{Road: n.loc, Addr: n.localPath})
	}
	for a := range n.apps { // a link the application opened to a device it has not named
		if a.peer == "" || a.peer == addr {
			eps = append(eps, Endpoint{Road: a, Addr: a.id})
		}
	}
	n.mu.Unlock()
	if len(eps) == 0 {
		return Peer{}, errors.New("the invite has no road we can use")
	}
	done := make(chan error, 1)
	t := time.NewTicker(initEvery)
	defer t.Stop()
	var local uint32
	for {
		n.mu.Lock()
		delete(n.hs, local)
		hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeXX, Initiator: true,
			Prologue: []byte(Prologue), StaticKeypair: n.ID.Key, PresharedKey: inv.Secret, PresharedKeyPlacement: 2})
		if err != nil {
			n.mu.Unlock()
			return Peer{}, err
		}
		msg1, _, _, _ := hs.WriteMessage(nil, nil)
		local = n.newIndexLocked()
		n.hs[local] = &handshake{pair: true, hs: hs, invite: inv, done: done, at: time.Now(), wants: wants}
		pkt := append([]byte{pPair1}, inv.ID()...)
		pkt = append(put32(pkt, local), msg1...)
		if !n.paused { // paused: try again on the next tick
			if rel != nil {
				rel.join(hexs(inv.ID()), "b") // again after a pause closed it
			}
			for _, e := range eps {
				_ = e.Road.Send(e.Addr, pkt)
			}
		}
		n.mu.Unlock()
		select {
		case err := <-done:
			if err != nil {
				return Peer{}, err
			}
			if p := n.Trust.Get(addr); p != nil {
				return *p, nil
			}
			return Peer{}, errors.New("pairing was not saved")
		case <-ctx.Done():
			n.mu.Lock()
			delete(n.hs, local)
			n.mu.Unlock()
			return Peer{}, ctx.Err()
		case <-t.C:
		}
	}
}

// Kinds of device (spec §1): what a device is for, told in the pairing payload and the hello.
const (
	KindUnknown  = 0 // not said (an older device): guess as before, e.g. by OS
	KindComputer = 1 // runs agents, serves tools
	KindClient   = 2 // an app a person holds: a phone, a desktop or web app
	KindPlugin   = 3 // a program on the same computer that adds tools to it
)

// pairInfo is the pairing handshake payload [name, boot, hints, signing key, os, kind, wants]:
// the last two are optional and a shorter one (an older device) leaves them zero; more elements
// than we know are ignored.
type pairInfo struct {
	Name     string
	Boot     uint32
	Hints    hintsWire
	SignKey  []byte
	OS       string
	Kind     int
	Wants    []Grant
	HasWants bool // the newcomer asked for something (spec §2); otherwise it asks for everything
}

func parsePair(b []byte) pairInfo {
	var a []cbor.RawMessage
	var p pairInfo
	if cbor.Unmarshal(b, &a) != nil {
		return p
	}
	for i, v := range []any{&p.Name, &p.Boot, &p.Hints, &p.SignKey, &p.OS, &p.Kind} {
		if i < len(a) {
			_ = cbor.Unmarshal(a[i], v)
		}
	}
	if len(a) > 6 {
		p.Wants, p.HasWants = parseGrants(a[6])
	}
	return p
}

// pairPayloadLocked is our payload; wants are what we ask to use (nil — not asking, the field
// is left out and so is the kind if we do not say one: an older device gets what it knows).
func (n *Node) pairPayloadLocked(wants []Grant) []byte {
	a := []any{n.Name, n.boot, toWire(n.hintsLocked()), n.ID.SignPublic(), runtime.GOOS}
	if n.Kind != KindUnknown || wants != nil {
		a = append(a, n.Kind)
	}
	if wants != nil {
		a = append(a, grantsWire(cleanGrants(wants)))
	}
	b, _ := cbor.Marshal(a)
	return b
}

// Befriend adds a known device without a pairing handshake: its key comes from the family
// book; the pair secret comes from both permanent keys (Identity.Shared).
func (n *Node) Befriend(p Peer) error {
	if p.Kind == KindPlugin {
		return errors.New("a plugin is never in the family")
	}
	if len(p.Key) != 32 || Address(p.Key) != p.Addr {
		return errors.New("key does not match address")
	}
	if old := n.Trust.Get(p.Addr); old != nil {
		old.Name, old.SignKey, old.OS = p.Name, p.SignKey, p.OS
		if p.Kind != KindUnknown {
			old.Kind = p.Kind
		}
		n.Trust.Put(*old)
		return nil
	}
	sec, err := n.ID.Shared(p.Key, "family-pair")
	if err != nil {
		return err
	}
	p.PairSecret = sec
	n.Trust.Put(p)
	return nil
}

// Forget drops a known device: we stop answering it (removed from the family). Our
// conversation's dictionaries and history go too.
func (n *Node) Forget(addr string) {
	n.mu.Lock()
	n.dicts.forget(addr)
	if ps := n.peers[addr]; ps != nil && ps.hist != nil {
		ps.hist.gone = true
	}
	_ = os.Remove(historyPath(n.dir, addr))
	delete(n.peers, addr)
	if s := n.current[addr]; s != nil {
		delete(n.current, addr)
		delete(n.sessions, s.local)
	}
	var fw []string // the devices we forwarded to it for: they learn it is withdrawn
	if p := n.Trust.Get(addr); p != nil {
		fw = p.Forward
	}
	n.Trust.Remove(addr)
	for _, a := range fw {
		n.helloLocked(a)
	}
	n.mu.Unlock()
}

// --- calls and events ---

// Call invokes tool.method on a known device and returns the result elements. It goes on
// stream 0: in order with every other stream-0 message.
func (n *Node) Call(ctx context.Context, peer string, tool, method int, args ...any) ([]cbor.RawMessage, error) {
	return n.CallOn(ctx, peer, 0, tool, method, args...)
}

// CallOn is Call on a stream: in order with the stream's other messages, independent of
// other streams (a loss on one does not hold up the rest). One stream per chat is natural.
// The result comes back on the same stream.
func (n *Node) CallOn(ctx context.Context, peer string, stream uint64, tool, method int, args ...any) ([]cbor.RawMessage, error) {
	n.mu.Lock()
	ps := n.peerLocked(peer)
	if ps == nil {
		n.mu.Unlock()
		return nil, errors.New("unknown device")
	}
	ps.callID++
	id := ps.callID
	ch := make(chan callResult, 1)
	ps.calls[id] = ch
	if tool == 0 {
		ps.sysCalls[id] = true
	}
	msg, err := cbor.Marshal(append([]any{0, id, tool, method}, args...))
	if err == nil {
		n.pushLocked(ps, msg, stream, tool != 0, false)
	}
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer func() {
		n.mu.Lock()
		delete(ps.calls, id)
		delete(ps.sysCalls, id)
		n.mu.Unlock()
	}()
	select {
	case r := <-ch:
		return r.res, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-n.stop: // no answer can come: a handler calling another device does not hold up Close
		return nil, errors.New("node closed")
	}
}

// Event sends event tool.event to a known device on stream 0 (in order, like calls).
func (n *Node) Event(peer string, tool, event int, args ...any) error {
	return n.EventOn(peer, 0, tool, event, args...)
}

// EventOn is Event on a stream (see CallOn).
func (n *Node) EventOn(peer string, stream uint64, tool, event int, args ...any) error {
	return n.EventOpts(peer, stream, tool, event, SendOpts{}, args...)
}

// SendOpts are how a message is sent beyond what it says.
type SendOpts struct {
	// Raw: the message is media (video) that is already compressed. It is sent as it is, never
	// compressed and never added to the history a dictionary is trained on (spec §5). The wire
	// is the same as for any message: the receiver needs nothing new.
	Raw bool
}

// EventOpts is EventOn with options (SendOpts).
func (n *Node) EventOpts(peer string, stream uint64, tool, event int, o SendOpts, args ...any) error {
	msg, err := cbor.Marshal(append([]any{3, tool, event}, args...))
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ps := n.peerLocked(peer)
	if ps == nil {
		return errors.New("unknown device")
	}
	if tool != 0 { // a tool's events go only to devices with at least read on it (spec §8.1)
		var grants []Grant
		if p := n.Trust.Get(peer); p != nil {
			grants = p.Grants
		}
		if n.grantLevelLocked(grants, n.toolNameLocked(tool)) < LevelRead {
			return nil
		}
	}
	if o.Raw {
		n.pushRawLocked(ps, msg, stream)
		return nil
	}
	n.pushLocked(ps, msg, stream, tool != 0, false)
	return nil
}

// Paths lists live roads to a known device: udp, relay:<address>.
func (n *Node) Paths(peer string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	ps := n.peers[peer]
	if ps == nil {
		return nil
	}
	now := time.Now()
	var out []string
	seen := map[string]bool{}
	for _, e := range ps.eps {
		name := e.ep.Road.Name()
		if now.Sub(e.lastRecv) <= aliveFor && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// info is the hello (spec §6, 0.2): [name, os, implementation, {tool: version}, [dictionaries], hints, kind, {name: [tool, version]}].
// The dictionaries are those peer may see.
func (n *Node) info(peer string) []any {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.infoLocked(peer)
}

func (n *Node) infoLocked(peer string) []any {
	tools := map[int]int{}
	add := func(tool int) {
		if _, named := n.numbers[tool]; tool != 0 && !named {
			tools[tool] = 1
		}
	}
	for k := range n.handlers {
		add(k[0])
	}
	for k := range n.levelHandlers { // tools whose handlers check the caller's level are tools too
		add(k[0])
	}
	for k := range n.toolHandlers { // a tool of the spec served by one handler (HandleToolAll)
		add(k)
	}
	info := []any{n.Name, runtime.GOOS, "p2pact-go", tools, n.dicts.ids(peer), toWire(n.hintsLocked()), n.Kind, n.namedLocked()}
	if fw := n.forwardsWire(peer); len(fw) > 0 { // whom we forward to for it (spec §3)
		info = append(info, fw)
	}
	return info
}

// SetAdvertise announces these addresses instead of our own in invites and hellos: behind
// port forwarding, a known public address, or a proxy. nil — our own addresses again.
func (n *Node) SetAdvertise(h *Hints) {
	n.mu.Lock()
	n.advertise = h
	n.mu.Unlock()
}

// reannounceLocked: our addresses changed (another network, an advertised address) — tell the
// devices in session at once with our hello, not at the next handshake: after a network switch
// they would keep trying the old address until a relay or a restart brought them together.
func (n *Node) reannounceLocked(now time.Time) {
	if now.Sub(n.hintsAt) < 5*time.Second {
		return
	}
	n.hintsAt = now
	cur, _ := cbor.Marshal(toWire(n.hintsLocked()))
	if n.hintsSent == nil || bytes.Equal(cur, n.hintsSent) {
		return // nothing announced yet, or the same
	}
	for peer := range n.current {
		n.sendInfoLocked(peer)
	}
}

func (n *Node) hintsLocked() Hints {
	if n.advertise != nil {
		h := *n.advertise
		if h.Relay == nil && n.own != nil {
			cp := *n.own
			h.Relay = &cp
		}
		if len(h.WS) == 0 {
			h.WS = n.ownWS
		}
		h.UDP = n.withReflexive(h.UDP)
		return h
	}
	var h Hints
	if n.udp != nil {
		h.UDP = n.withReflexive(n.udp.localAddrs())
	}
	if n.tcp != nil {
		h.TCP = n.tcp.localAddrs()
	}
	if n.own != nil {
		cp := *n.own
		h.Relay = &cp
	}
	h.WS = n.ownWS
	return h
}

// --- receiving ---

func (n *Node) receive(pkt []byte, from Endpoint) {
	if len(pkt) < 5 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.receiveLocked(pkt, from)
}

func (n *Node) receiveLocked(pkt []byte, from Endpoint) {
	if n.paused { // what came is dropped unanswered: its sender sends it again after we resume
		return
	}
	now := time.Now()
	switch pkt[0] {
	case pData:
		n.onDataLocked(now, pkt, from)
	case pInit:
		n.onInitLocked(now, pkt, from)
	case pResp:
		n.onRespLocked(now, pkt, from)
	case pPair1:
		n.onPair1Locked(now, pkt, from)
	case pPair2:
		n.onPair2Locked(now, pkt, from)
	case pPair3:
		n.onPair3Locked(now, pkt, from)
	case pObserve:
		n.onObserveLocked(now, pkt, from)
	case pReset:
		idx := u32(pkt[1:5])
		for _, s := range n.sessions {
			if s.remote == idx {
				delete(n.sessions, s.local)
				if n.current[s.peer] == s {
					delete(n.current, s.peer)
				}
			}
		}
	}
}

func (n *Node) onDataLocked(now time.Time, pkt []byte, from Endpoint) {
	if len(pkt) < dataHeader+16 {
		return
	}
	s := n.sessions[u32(pkt[1:5])]
	if s == nil {
		// our handshake is still waiting for its reply, and data from the new session
		// overtook it: hold the data instead of resetting the session
		if h := n.hs[u32(pkt[1:5])]; h != nil && !h.pair && len(h.early) < 16 {
			h.early = append(h.early, earlyPacket{append([]byte(nil), pkt...), from})
			return
		} else if h != nil && !h.pair {
			n.dropPeerLocked(h.peer, now, "early data overflow", "16 packets already held for a handshake still waiting for its reply")
		}
		k := from.key()
		if now.Sub(n.resetAt[k]) >= 5*time.Second {
			n.resetAt[k] = now
			_ = from.Road.Send(from.Addr, put32([]byte{pReset}, u32(pkt[1:5])))
		}
		return
	}
	cnt := uint64(u32(pkt[5:9]))
	plain, err := s.recv.Decrypt(nil, cnt, pkt[:dataHeader], pkt[dataHeader:])
	if err != nil {
		n.dropPeerLocked(s.peer, now, "decrypt failed", "session %d counter %d: %v", s.local, cnt, err)
		return
	}
	if !s.win.accept(cnt) {
		n.dropPeerLocked(s.peer, now, "replay window", "session %d counter %d already seen or too old", s.local, cnt)
		return
	}
	s.lastRecv = now
	if n.current[s.peer] == nil {
		n.current[s.peer] = s
	}
	ps := n.peerLocked(s.peer)
	ps.heard = true
	// a packet on a better road than the one in use (a probe, spec §7) is answered on it: the
	// other side hears the road too, and both move to it
	better := false
	if c := n.candidatesLocked(s.peer, ps, now, false); len(c) == 1 && roadRank(from.Road) < roadRank(c[0].ep.Road) {
		better = true
	}
	n.seenLocked(ps, from, now, s.local)
	if better {
		n.sealToLocked(s, ps.eps[from.key()], now, keepalive())
	}
	_ = ps.st.receive(now, plain, func(msg []byte, zip bool, st uint64) { n.inboundLocked(s.peer, msg, zip, st) })
	if !ps.st.ackDue.IsZero() && !now.Before(ps.st.ackDue) {
		n.wakeLocked() // an ack is due now
	}
}

// onInitLocked: a known device starts a session (Noise_IK) with data in the first packet.
func (n *Node) onInitLocked(now time.Time, pkt []byte, from Endpoint) {
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeIK,
		Prologue: []byte(Prologue), StaticKeypair: n.ID.Key})
	if err != nil {
		return
	}
	payload, _, _, err := hs.ReadMessage(nil, pkt[5:])
	if err != nil || len(payload) < 12 {
		return
	}
	peer := Address(hs.PeerStatic())
	known := n.Trust.Get(peer)
	if known == nil {
		return // silence to strangers (spec §4.2)
	}
	if known.localOnly() && !n.isLocalLocked(from) {
		return // a plugin (or a LocalOnly device) is reachable over the local socket only (spec §2)
	}
	ps := n.peerLocked(peer)
	ts := binary.BigEndian.Uint64(payload[:8])
	age := now.Sub(time.Unix(0, int64(ts)))
	if ts <= ps.lastTS || age > tsSkew || age < -tsSkew {
		return // replay of an old start
	}
	ps.lastTS = ts
	local := n.newIndexLocked()
	resp, cs1, cs2, err := hs.WriteMessage(nil, binary.BigEndian.AppendUint32(nil, n.bootFor(ps)))
	if err != nil || cs1 == nil {
		return
	}
	s := &session{peer: peer, local: local, remote: u32(pkt[1:5]), send: cs2.Cipher(), recv: cs1.Cipher(), lastRecv: now}
	n.sessions[local] = s
	n.current[peer] = s
	n.handshakes.Add(1)
	n.seenLocked(ps, from, now, s.local)
	n.punchIfRelayedLocked(now, peer, ps, from)
	n.bootLocked(ps, binary.BigEndian.Uint32(payload[8:12]))
	out := put32(put32([]byte{pResp}, s.remote), local)
	_ = from.Road.Send(from.Addr, append(out, resp...))
	// data in the first packet; from a device that has not heard our boot id it may be
	// numbered for our previous boot, to be renumbered once it gets our reply: drop it
	// unacknowledged, it comes again in the session
	if len(payload) > 12 && ps.heard {
		_ = ps.st.receive(now, payload[12:], func(msg []byte, zip bool, st uint64) { n.inboundLocked(peer, msg, zip, st) })
	} else if len(payload) > 12 {
		n.dropLocked(ps, now, "first data before our boot id was heard", "%d bytes of first data in a handshake from a device that has not heard our boot id", len(payload)-12)
	}
	n.sendInfoLocked(peer)
}

func (n *Node) onRespLocked(now time.Time, pkt []byte, from Endpoint) {
	if len(pkt) < 9 {
		return
	}
	local := u32(pkt[1:5])
	h := n.hs[local]
	if h == nil || h.pair {
		return
	}
	payload, cs1, cs2, err := h.hs.ReadMessage(nil, pkt[9:])
	if err != nil || cs1 == nil || len(payload) < 4 {
		return
	}
	delete(n.hs, local)
	s := &session{peer: h.peer, local: local, remote: u32(pkt[5:9]), send: cs1.Cipher(), recv: cs2.Cipher(), lastRecv: now}
	n.sessions[local] = s
	n.current[h.peer] = s
	n.handshakes.Add(1)
	ps := n.peerLocked(h.peer)
	ps.heard = true
	n.seenLocked(ps, from, now, s.local)
	n.punchIfRelayedLocked(now, h.peer, ps, from)
	n.bootLocked(ps, binary.BigEndian.Uint32(payload[:4]))
	n.sendInfoLocked(h.peer)
	for _, e := range h.early {
		n.onDataLocked(now, e.pkt, e.from)
	}
}

// onPair1Locked: someone joins with our invite (Noise_XXpsk2, we respond).
func (n *Node) onPair1Locked(now time.Time, pkt []byte, from Endpoint) {
	if len(pkt) < 21 {
		return
	}
	inv := n.invites[hexs(pkt[1:17])]
	if inv == nil || now.After(inv.Exp) {
		return
	}
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeXX,
		Prologue: []byte(Prologue), StaticKeypair: n.ID.Key, PresharedKey: inv.Secret, PresharedKeyPlacement: 2})
	if err != nil {
		return
	}
	if _, _, _, err := hs.ReadMessage(nil, pkt[21:]); err != nil {
		return
	}
	msg2, _, _, err := hs.WriteMessage(nil, n.pairPayloadLocked(nil))
	if err != nil {
		return
	}
	local := n.newIndexLocked()
	n.hs[local] = &handshake{pair: true, hs: hs, invite: inv, at: now, remoteIdx: u32(pkt[17:21])}
	out := put32(put32([]byte{pPair2}, u32(pkt[17:21])), local)
	_ = from.Road.Send(from.Addr, append(out, msg2...))
}

// onPair2Locked: we are joining; the invite owner answered.
func (n *Node) onPair2Locked(now time.Time, pkt []byte, from Endpoint) {
	if len(pkt) < 9 {
		return
	}
	local := u32(pkt[1:5])
	h := n.hs[local]
	if h == nil || !h.pair || h.done == nil {
		return
	}
	payload, _, _, err := h.hs.ReadMessage(nil, pkt[9:])
	if err != nil {
		return // wrong secret or a stranger
	}
	if hexs(h.hs.PeerStatic()) != hexs(h.invite.Key) {
		h.done <- errors.New("device key does not match the invite")
		delete(n.hs, local)
		return
	}
	pp := parsePair(payload)
	msg3, cs1, cs2, err := h.hs.WriteMessage(nil, n.pairPayloadLocked(h.wants))
	if err != nil || cs1 == nil {
		return
	}
	delete(n.hs, local)
	peer := Address(h.invite.Key)
	hints := fromWire(pp.Hints)
	if len(hints.UDP) == 0 {
		hints.UDP = h.invite.Hints.UDP
	}
	if len(hints.TCP) == 0 {
		hints.TCP = h.invite.Hints.TCP
	}
	if hints.Relay == nil {
		hints.Relay = h.invite.Hints.Relay
	}
	if len(hints.WS) == 0 {
		hints.WS = h.invite.Hints.WS
	}
	p := Peer{Addr: peer, Key: h.invite.Key, Name: pp.Name, PairSecret: h.invite.Secret, Hints: hints, SignKey: pp.SignKey, OS: pp.OS, Kind: pp.Kind, Local: n.isLocalLocked(from)}
	if h.wants != nil {
		p.Granted = []Grant{} // asked, so nothing until the person decides (first 0.6, spec §2)
	}
	n.Trust.Put(p)
	s := &session{peer: peer, local: local, remote: u32(pkt[5:9]), send: cs1.Cipher(), recv: cs2.Cipher(), lastRecv: now}
	n.sessions[local] = s
	n.current[peer] = s
	ps := n.peerLocked(peer)
	n.seenLocked(ps, from, now, s.local)
	n.bootLocked(ps, pp.Boot)
	n.punchIfRelayedLocked(now, peer, ps, from)
	_ = from.Road.Send(from.Addr, append(put32([]byte{pPair3}, s.remote), msg3...))
	n.pairedLocked(p)
	h.done <- nil
}

// onPair3Locked: the joiner confirmed; pairing is complete.
func (n *Node) onPair3Locked(now time.Time, pkt []byte, from Endpoint) {
	local := u32(pkt[1:5])
	h := n.hs[local]
	if h == nil || !h.pair || h.done != nil {
		return
	}
	payload, cs1, cs2, err := h.hs.ReadMessage(nil, pkt[5:])
	if err != nil || cs1 == nil {
		return
	}
	pp := parsePair(payload)
	preset, forProgram := n.inviteGrants[hexs(h.invite.ID())]
	if (pp.Kind == KindPlugin || forProgram) && (pp.Kind != KindPlugin || !n.isLocalLocked(from)) {
		return // a plugin pairs over the local socket only, with an invite made for programs (spec §2)
	}
	delete(n.hs, local)
	delete(n.invites, hexs(h.invite.ID())) // single use
	n.saveInvitesLocked()
	if n.own != nil {
		n.relayLocked(*n.own).leave(hexs(h.invite.ID()))
	}
	key := h.hs.PeerStatic()
	peer := Address(key)
	p := Peer{Addr: peer, Key: append([]byte(nil), key...), Name: pp.Name, PairSecret: h.invite.Secret, Hints: fromWire(pp.Hints),
		SignKey: pp.SignKey, OS: pp.OS, Kind: pp.Kind, Via: hexs(h.invite.ID())}
	// what the newcomer may use (spec §2): without wants it asks for everything and keeps the
	// default; with them, and no OnWants to narrow them, it gets what it asked. With OnWants
	// the application decides: until it does the newcomer may use nothing.
	ask := false
	if pp.HasWants {
		p.Grants = cleanGrants(pp.Wants)
	}
	on := n.OnWants
	if n.inviteAsk[hexs(h.invite.ID())] && n.OnAsk != nil {
		on = n.OnAsk
	}
	delete(n.inviteAsk, hexs(h.invite.ID()))
	if on != nil {
		ask = true
		p.Grants = []Grant{}
	}
	if forProgram { // the install gave the grants: nobody is asked
		ask, p.Grants = false, cleanGrants(preset)
	}
	if pp.Kind == KindPlugin { // reachable over the local socket only
		p.Hints = Hints{}
	}
	delete(n.inviteGrants, hexs(h.invite.ID()))
	n.Trust.Put(p)
	// the joiner was the initiator; we are the responder
	s := &session{peer: peer, local: local, remote: h.remoteIdx, send: cs2.Cipher(), recv: cs1.Cipher(), lastRecv: now}
	n.sessions[local] = s
	n.current[peer] = s
	ps := n.peerLocked(peer)
	n.seenLocked(ps, from, now, s.local)
	n.bootLocked(ps, pp.Boot)
	n.punchIfRelayedLocked(now, peer, ps, from)
	if ask {
		wants := pp.Wants
		if !pp.HasWants {
			wants = DefaultGrants()
		}
		n.sendInfoLocked(peer)
		n.goLocked(func() {
			grants, ok := on(p, cleanGrants(wants))
			if !ok {
				n.Forget(peer)
				return
			}
			_ = n.SetGrants(peer, grants)
			if n.OnPaired != nil {
				n.OnPaired(*n.Trust.Get(peer))
			}
		})
		return
	}
	n.pairedLocked(p)
}

func (n *Node) pairedLocked(p Peer) {
	n.sendInfoLocked(p.Addr)
	if on := n.OnPaired; on != nil {
		n.goLocked(func() { on(p) })
	}
}

// bootLocked records the other device's boot id; a change means its receiving restarted.
func (n *Node) bootLocked(ps *peerState, boot uint32) {
	if ps.boot != 0 && ps.boot != boot {
		ps.st.reset()
	}
	ps.boot = boot
}

// sendInfoLocked sends our hello: name and where to find us (event 0.2).
func (n *Node) sendInfoLocked(peer string) {
	n.hintsSent, _ = cbor.Marshal(toWire(n.hintsLocked())) // what the devices know of us (reannounceLocked)
	msg, _ := cbor.Marshal(append([]any{3, 0, 2}, n.infoLocked(peer)...))
	n.pushLocked(n.peerLocked(peer), msg, 0, false, false)
	n.grantsEventLocked(peer)
}

// messageLocked handles a reassembled message (spec §6).
func (n *Node) messageLocked(peer string, msg []byte, stream uint64) {
	var a []cbor.RawMessage
	if cbor.Unmarshal(msg, &a) != nil || len(a) < 2 {
		n.dropPeerLocked(peer, time.Now(), "message malformed", "%d bytes, not a message", len(msg))
		return
	}
	var kind int
	if cbor.Unmarshal(a[0], &kind) != nil {
		n.dropPeerLocked(peer, time.Now(), "message malformed", "%d bytes, no kind", len(msg))
		return
	}
	ps := n.peerLocked(peer)
	switch kind {
	case 0: // call
		if len(a) < 4 {
			n.dropPeerLocked(peer, time.Now(), "message malformed", "call of %d fields", len(a))
			return
		}
		var id uint64
		var tool, method int
		if cbor.Unmarshal(a[1], &id) != nil || cbor.Unmarshal(a[2], &tool) != nil || cbor.Unmarshal(a[3], &method) != nil {
			n.dropPeerLocked(peer, time.Now(), "message malformed", "call with a bad id, tool or method")
			return
		}
		if tool != 0 {
			n.hearLocked(ps, msg)
		}
		h := n.handlers[[2]int{tool, method}]
		var level int
		forbidden := false
		if tool != 0 { // grants (spec §8.1): tool 0 is always allowed
			var grants []Grant
			if p := n.Trust.Get(peer); p != nil {
				grants = p.Grants
			}
			level = n.grantLevelLocked(grants, n.toolNameLocked(tool))
			forbidden = level < n.requiredLevelLocked(tool, method)
		}
		if lh := n.levelHandlers[[2]int{tool, method}]; lh != nil && !forbidden {
			h = func(peer string, args []cbor.RawMessage) ([]any, error) { return lh(peer, level, args) }
		} else if th := n.toolHandlers[tool]; th != nil && h == nil && !forbidden {
			h = func(peer string, args []cbor.RawMessage) ([]any, error) { return th(peer, level, method, args) }
		}
		args := a[4:]
		boot := ps.boot
		reply := func(res []any, err error) {
			var out []any
			if err != nil {
				var e *Error
				if !errors.As(err, &e) {
					e = &Error{Code: ErrFailed, Text: err.Error()}
				}
				out = []any{2, id, e.Code, e.Text}
			} else {
				out = append([]any{1, id}, res...)
			}
			b, _ := cbor.Marshal(out)
			n.mu.Lock()
			// the result goes back on the call's stream, unless the caller restarted meanwhile
			if ps := n.peerLocked(peer); ps != nil && (boot == 0 || ps.boot == boot) {
				if tool == 0 && method == 2 { // a hello, like the event: never compressed
					ps.st.push(b, false, stream, true)
					n.wakeLocked()
				} else {
					n.pushLocked(ps, b, stream, tool != 0, true)
				}
			}
			n.mu.Unlock()
		}
		run := func() {
			if forbidden {
				reply(nil, &Error{Code: ErrForbidden, Text: "forbidden"})
				return
			}
			if h == nil {
				reply(nil, &Error{Code: ErrNoMethod, Text: "no such method"})
				return
			}
			res, err := h(peer, args)
			var l *later
			if errors.As(err, &l) { // the turn ends here; the reply goes when the work is done
				n.inflight.Add(1) // this handler is still counted: Close cannot be past its wait
				go func() { defer n.inflight.Done(); reply(l.work()) }()
				return
			}
			reply(res, err)
		}
		if tool == 0 { // service calls (a dictionary, a ping) never wait behind a slow handler
			if !n.stoppedLocked() {
				n.inflight.Add(1)
				go func() { defer n.inflight.Done(); run() }()
			}
		} else {
			n.inboxLocked(ps, stream, run)
		}
	case 1, 2: // result, error
		var id uint64
		if cbor.Unmarshal(a[1], &id) != nil {
			return
		}
		ch := ps.calls[id]
		if ch == nil {
			return
		}
		if !ps.sysCalls[id] {
			n.hearLocked(ps, msg)
		}
		if kind == 1 {
			ch <- callResult{res: a[2:]}
			return
		}
		e := &Error{Code: ErrFailed}
		if len(a) > 3 {
			_ = cbor.Unmarshal(a[2], &e.Code)
			_ = cbor.Unmarshal(a[3], &e.Text)
		}
		ch <- callResult{err: e}
	case 3: // event
		if len(a) < 3 {
			return
		}
		var tool, ev int
		if cbor.Unmarshal(a[1], &tool) != nil || cbor.Unmarshal(a[2], &ev) != nil {
			return
		}
		if tool == 0 && ev == 2 && len(a) >= 9 { // hello: name and hints
			var name, goos string
			var hw hintsWire
			_ = cbor.Unmarshal(a[3], &name)
			_ = cbor.Unmarshal(a[4], &goos)
			_ = cbor.Unmarshal(a[8], &hw)
			var oldUDP []string
			if p := n.Trust.Get(peer); p != nil {
				oldUDP = p.Hints.UDP
			}
			n.Trust.SetHints(peer, name, goos, fromWire(hw))
			if p := n.Trust.Get(peer); p != nil && !slices.Equal(oldUDP, p.Hints.UDP) {
				n.punchLocked(time.Now(), peer, ps) // its addresses changed: try them (spec §7)
			}
			if len(a) >= 10 {
				var kind int
				if cbor.Unmarshal(a[9], &kind) == nil {
					n.Trust.SetKind(peer, kind)
				}
			}
			ps.fixed = map[int]int{}
			_ = cbor.Unmarshal(a[6], &ps.fixed)
			ps.named = nil
			if len(a) >= 11 {
				var named map[string][]int
				if cbor.Unmarshal(a[10], &named) == nil {
					ps.named = map[string]toolRef{}
					for name, v := range named {
						if len(v) >= 2 {
							ps.named[name] = toolRef{v[0], v[1]}
						}
					}
				}
			}
			var fw *cbor.RawMessage
			if len(a) >= 12 {
				fw = &a[11]
			}
			n.heardForwardsLocked(peer, ps, fw)
			if on := n.OnHello; on != nil {
				n.goLocked(func() { on(peer) })
			}
			ps.dicts, ps.lacks, ps.tried = nil, nil, nil
			_ = cbor.Unmarshal(a[7], &ps.dicts)
			n.fetchNewLocked(peer, ps)
			n.drainLocked(peer, ps)
			return
		}
		if tool == 0 && ev == 6 && len(a) >= 4 { // what we may use of its tools
			if g, ok := parseGrants(a[3]); ok {
				n.Trust.SetGranted(peer, g)
				if on := n.OnGranted; on != nil {
					n.goLocked(func() { on(peer, g) })
				}
			}
			return
		}
		if tool == 0 && ev == evForward { // carry a packet to another device (spec §3)
			n.forwardLocked(peer, a[3:])
			return
		}
		if tool == 0 && ev == evForwarded { // a packet another device sent us through this one
			n.forwardedLocked(peer, a[3:])
			return
		}
		if tool == 0 && ev == 5 && len(a) >= 4 { // the dictionary list changed
			ps.dicts, ps.lacks, ps.tried = nil, nil, nil
			_ = cbor.Unmarshal(a[3], &ps.dicts)
			n.fetchNewLocked(peer, ps)
			n.drainLocked(peer, ps)
			return
		}
		if tool != 0 {
			n.hearLocked(ps, msg)
		}
		if on := n.OnEvent; on != nil {
			args := a[3:]
			n.inboxLocked(ps, stream, func() { on(peer, tool, ev, args) })
		}
	}
}

// inbox runs a stream's calls and events one at a time, in the order they came (spec §6).
type inbox struct {
	q       []func()
	running bool
}

// inboxLocked queues f behind the stream's earlier calls and events. Each stream has its own
// worker while it has work: a slow handler holds up its stream only, never the node's lock.
// Once the node is closing nothing is queued, and a worker stops after the handler it runs:
// what is still queued is dropped (Close waits for the handler, not for the queue).
func (n *Node) inboxLocked(ps *peerState, stream uint64, f func()) {
	if n.stoppedLocked() {
		return
	}
	if ps.inbox == nil {
		ps.inbox = map[uint64]*inbox{}
	}
	ib := ps.inbox[stream]
	if ib == nil {
		ib = &inbox{}
		ps.inbox[stream] = ib
	}
	ib.q = append(ib.q, f)
	if ib.running {
		return
	}
	ib.running = true
	n.inflight.Add(1)
	go func() {
		defer n.inflight.Done()
		for {
			n.mu.Lock()
			if len(ib.q) == 0 || n.stoppedLocked() {
				delete(ps.inbox, stream)
				n.mu.Unlock()
				return
			}
			f := ib.q[0]
			ib.q = ib.q[1:]
			n.mu.Unlock()
			f()
		}
	}()
}

// --- sending ---

func (n *Node) peerLocked(peer string) *peerState {
	ps := n.peers[peer]
	if ps == nil {
		if n.Trust.Get(peer) == nil {
			return nil
		}
		ps = &peerState{addr: peer, st: newStream(), eps: map[string]*epState{}, calls: map[uint64]chan callResult{},
			sysCalls: map[uint64]bool{}}
		ps.st.drop = func(now time.Time, reason, detail string) { n.dropLocked(ps, now, reason, "%s", detail) }
		n.peers[peer] = ps
	}
	return ps
}

func (n *Node) seenLocked(ps *peerState, from Endpoint, now time.Time, session uint32) {
	k := from.key()
	e := ps.eps[k]
	if e == nil {
		e = &epState{ep: from}
		ps.eps[k] = e
	}
	e.lastRecv, e.session = now, session
}

// candidatesLocked picks where to send: live roads; with none alive or on retransmission,
// all hints as well (blindly).
func (n *Node) candidatesLocked(peer string, ps *peerState, now time.Time, all bool) []*epState {
	var alive []*epState
	for _, e := range ps.eps {
		if now.Sub(e.lastRecv) <= aliveFor {
			alive = append(alive, e)
		}
	}
	// prefer roads the current session was heard on: earlier sessions (the device before a
	// restart, another program with the same keys) may have used roads that are gone now
	if s := n.current[peer]; s != nil && !all {
		var cur []*epState
		for _, e := range alive {
			if e.session == s.local {
				cur = append(cur, e)
			}
		}
		if len(cur) > 0 {
			alive = cur
		}
	}
	if len(alive) > 0 && !all {
		// the road heard from last: a device that reconnected (a new TCP connection, a new
		// port behind NAT, UDP blocked so it moved to TCP) leaves its old endpoint "alive"
		// for a while, but it is dead. A better kind of road wins only if it was heard from
		// within half a second of it (a working UDP road hears something all the time).
		best := alive[0]
		for _, e := range alive[1:] {
			if e.lastRecv.After(best.lastRecv) {
				best = e
			}
		}
		for _, e := range alive {
			if roadRank(e.ep.Road) < roadRank(best.ep.Road) && best.lastRecv.Sub(e.lastRecv) < 500*time.Millisecond {
				best = e
			}
		}
		return []*epState{best}
	}
	out := alive
	p := n.Trust.Get(peer)
	if p == nil {
		return out
	}
	add := func(ep Endpoint) {
		k := ep.key()
		if ps.eps[k] == nil {
			ps.eps[k] = &epState{ep: ep}
		}
		for _, e := range out {
			if e == ps.eps[k] {
				return
			}
		}
		out = append(out, ps.eps[k])
	}
	if p.Local && n.loc != nil && n.localPath != "" { // the device we dial on this computer
		add(Endpoint{Road: n.loc, Addr: n.localPath})
	}
	if p.localOnly() { // reachable over the local socket only, on the connection it opened
		return out
	}
	if n.udp != nil {
		for _, a := range p.Hints.UDP {
			add(Endpoint{Road: n.udp, Addr: a})
		}
	}
	if n.tcp != nil {
		for _, a := range p.Hints.TCP {
			add(Endpoint{Road: n.tcp, Addr: a})
		}
	}
	if r := n.pairRelayLocked(p); r != nil {
		add(Endpoint{Road: r, Addr: p.relayChannel()})
	}
	for a := range n.apps { // a road the application opened to this device
		if a.peer == peer {
			add(Endpoint{Road: a, Addr: a.id})
		}
	}
	for x, xs := range n.peers { // devices that forward to it for us (spec §3)
		if x != peer && n.current[x] != nil && slices.Contains(xs.forwards, peer) {
			add(Endpoint{Road: n.viaLocked(x), Addr: peer})
		}
	}
	// a road via a third device takes retransmissions only while no other road is live:
	// every packet on it costs the forwarder (spec §7)
	other := false
	for _, e := range alive {
		if !isVia(e.ep.Road) {
			other = true
		}
	}
	if other {
		out = slices.DeleteFunc(out, func(e *epState) bool { return isVia(e.ep.Road) })
	}
	return out
}

// roadRank orders kinds of roads (spec §7): UDP, then TCP, then a relay, then a road the
// application provides (a slow local link: Bluetooth).
func roadRank(r Road) int {
	if a, ok := r.(*AttachedRoad); ok {
		if a.cfg.Direct {
			return 1 // a direct link (a WebRTC data channel) ranks with TCP, above a relay
		}
		return 3
	}
	if isVia(r) {
		return 3 // with an application road: it carries the session while nothing better is up
	}
	switch r.Name() {
	case "udp":
		return 0
	case "tcp", "local":
		return 1
	}
	return 2
}

// pairRelayLocked picks the pair's relay: the one of the lower address, else the other's.
func (n *Node) pairRelayLocked(p *Peer) *RelayRoad {
	mine, theirs := n.own, p.Hints.Relay
	first, second := mine, theirs
	if p.Addr < n.ID.Addr() {
		first, second = theirs, mine
	}
	h := first
	if h == nil {
		h = second
	}
	if h == nil {
		return nil
	}
	return n.relayLocked(*h)
}

func (n *Node) relayLocked(h RelayHint) *RelayRoad {
	r := n.rel[h.Addr]
	if r == nil {
		r = newRelayRoad(h, n.receive)
		r.up = n.relayUp
		n.rel[h.Addr] = r
	}
	return r
}

// sendLocked sends data packet content: on the best road, or on all when retransmitting.
func (n *Node) sendLocked(now time.Time, peer string, ps *peerState, s *session, plain []byte, all bool) {
	if n.paused {
		return
	}
	hdr := put32(put32([]byte{pData}, s.remote), uint32(s.sendN))
	pkt := s.send.Encrypt(append([]byte(nil), hdr...), s.sendN, hdr, plain)
	s.sendN++
	for _, e := range n.candidatesLocked(peer, ps, now, all) {
		if e.ep.Road.Send(e.ep.Addr, pkt) == nil {
			e.lastSend = now
		}
	}
}

// startInitLocked starts a session with a known device (Noise_IK); first is first-packet data.
func (n *Node) startInitLocked(now time.Time, peer string, ps *peerState, first []byte) {
	p := n.Trust.Get(peer)
	if p == nil || n.paused || now.Sub(ps.lastInit) < ps.initGap() {
		return
	}
	ps.lastInit = now
	// keep the last few unanswered starts: a reply to any of them opens the session (on a
	// slow link the reply to an earlier one may come after we retried)
	var pending []uint32
	for idx, h := range n.hs {
		if !h.pair && h.peer == peer {
			pending = append(pending, idx)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return n.hs[pending[i]].at.Before(n.hs[pending[j]].at) })
	for len(pending) >= 3 {
		delete(n.hs, pending[0])
		pending = pending[1:]
	}
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeIK, Initiator: true,
		Prologue: []byte(Prologue), StaticKeypair: n.ID.Key, PeerStatic: p.Key})
	if err != nil {
		return
	}
	payload := binary.BigEndian.AppendUint64(nil, uint64(now.UnixNano()))
	payload = binary.BigEndian.AppendUint32(payload, n.bootFor(ps))
	payload = append(payload, first...)
	msg1, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return
	}
	local := n.newIndexLocked()
	n.hs[local] = &handshake{hs: hs, peer: peer, at: now}
	pkt := append(put32([]byte{pInit}, local), msg1...)
	for _, e := range n.candidatesLocked(peer, ps, now, true) {
		if e.ep.Road.Send(e.ep.Addr, pkt) == nil {
			e.lastSend = now
		}
	}
}

// pumpLocked sends what is queued and what is due for retransmission.
func (n *Node) pumpLocked(now time.Time) {
	if n.paused { // nothing goes, and no timer counts a try: delivery resumes where it stopped
		return
	}
	n.fwdReleaseLocked(now)
	for peer, ps := range n.peers {
		s := n.current[peer]
		if s == nil {
			// take a part for the first packet only when a handshake really goes out:
			// otherwise it would count as sent and wait for its retransmission timer
			if !ps.st.idle() && now.Sub(ps.lastInit) >= ps.initGap() && n.Trust.Get(peer) != nil {
				first, _ := ps.st.nextPacket(now, false)
				n.startInitLocked(now, peer, ps, first)
			}
			continue
		}
		// nothing for 10 s while retransmitting: the session looks dead, start a new one
		if !ps.st.idle() && now.Sub(s.lastRecv) > 10*time.Second && n.stuckLocked(ps) {
			delete(n.current, peer)
			n.goneLocked(peer)
			continue
		}
		// the device is heard but our parts are not acknowledged for 10 s: the delivery state of
		// the pair is out of step; what a restart does, for this pair only
		if !ps.st.idle() && n.stuckLocked(ps) && !ps.st.progress.IsZero() &&
			now.Sub(ps.st.progress) > stallAfter && now.Sub(ps.stallAt) >= stallGap {
			n.resetPairLocked(now, peer, ps)
			continue
		}
		if c := n.candidatesLocked(peer, ps, now, false); len(c) == 1 {
			// a road via a third device may drop (the forwarder's limits): a window applies, as on UDP
			ps.st.reliable, ps.st.link = c[0].ep.Road.Name() != "udp" && !isVia(c[0].ep.Road), 0
			if a, ok := c[0].ep.Road.(*AttachedRoad); ok {
				ps.st.reliable, ps.st.link = a.cfg.Stream, a.rate()
			}
		}
		for i := 0; ; i++ {
			if i == 256 { // a burst at a time; the rest on the next wake
				n.wakeLocked()
				break
			}
			plain, retry := ps.st.nextPacket(now, false)
			if plain == nil {
				break
			}
			n.sendLocked(now, peer, ps, s, plain, retry)
		}
		for _, e := range ps.eps { // keepalive on every quiet road
			if now.Sub(e.lastRecv) <= aliveFor && now.Sub(e.lastSend) >= keepaliveGap {
				hdr := put32(put32([]byte{pData}, s.remote), uint32(s.sendN))
				pkt := s.send.Encrypt(append([]byte(nil), hdr...), s.sendN, hdr, keepalive())
				s.sendN++
				if e.ep.Road.Send(e.ep.Addr, pkt) == nil {
					e.lastSend = now
				}
			}
		}
		n.punchStepLocked(now, peer, ps, s)
	}
}

// probeLocked tries the direct roads to a device while the session runs over a relay or a
// road the application provides (spec §7): a keepalive to every UDP and TCP address known
// for it, every probeEvery. The one that answers is live, and being better it takes over.
func (n *Node) probeLocked(now time.Time, peer string, ps *peerState, s *session) {
	if now.Sub(ps.lastProbe) < probeEvery {
		return
	}
	c := n.candidatesLocked(peer, ps, now, false)
	if len(c) != 1 || roadRank(c[0].ep.Road) < 2 {
		return
	}
	ps.lastProbe = now
	for _, e := range n.candidatesLocked(peer, ps, now, true) {
		if roadRank(e.ep.Road) < 2 {
			n.sealToLocked(s, e, now, keepalive())
		}
	}
}

// initGap is how long to wait for a handshake reply before retrying: three round trips as
// last measured with this device (250 ms – 2 s), a second when unknown (like TCP and QUIC).
func (ps *peerState) initGap() time.Duration {
	if ps.st.srtt == 0 {
		return initEvery
	}
	return min(max(3*ps.st.srtt, 250*time.Millisecond), 2*time.Second)
}

// reachableLocked tells whether some road to the device is alive.
func (n *Node) reachableLocked(ps *peerState, now time.Time) bool {
	for _, e := range ps.eps {
		if now.Sub(e.lastRecv) <= aliveFor {
			return true
		}
	}
	return false
}

// goneLocked tells the application that the device went out of reach (OnGone).
func (n *Node) goneLocked(peer string) {
	if on := n.OnGone; on != nil {
		n.goLocked(func() { on(peer) })
	}
}

const (
	stallAfter = 10 * time.Second // no part acknowledged for this long (and tried 4 times): reset the pair
	stallGap   = 30 * time.Second // and not again sooner than this for a device
	dropEvery  = 10 * time.Second // a reason for dropped input is logged this often at most
)

// bootFor is the boot id we tell a device: the node's, or the one chosen after a stall.
func (n *Node) bootFor(ps *peerState) uint32 {
	if ps != nil && ps.bootOut != 0 {
		return ps.bootOut
	}
	return n.boot
}

// resetPairLocked does for one device what our restart would: a new boot id for it, delivery
// to and from it from zero, sessions with it dropped. The device sees the boot id change in
// our next handshake and resets its side too; nothing extra goes on the wire. Delivery and
// what we send is kept (renumbered, replies dropped, as after any restart); OnGone is not
// called: the device is heard, and OnHello follows with the new session.
func (n *Node) resetPairLocked(now time.Time, peer string, ps *peerState) {
	old := n.bootFor(ps)
	boot := old
	for boot == old || boot == 0 || boot == n.boot {
		boot = binary.BigEndian.Uint32(randBytes(4))
	}
	n.logf("p2pact: %s: delivery stalled (no part acknowledged for %v, the device is heard); starting the pair afresh, boot id %08x -> %08x",
		shortAddr(peer), now.Sub(ps.st.progress).Round(time.Second), old, boot)
	ps.bootOut, ps.stallAt = boot, now
	ps.heard = false // it has not heard the new boot id: first data of its handshake waits (spec §4.2)
	ps.st.reset()
	for idx, s := range n.sessions { // data on an old session would be numbered for the old boot
		if s.peer == peer {
			delete(n.sessions, idx)
		}
	}
	for idx, h := range n.hs { // handshakes under way carry the old boot id
		if !h.pair && h.peer == peer {
			delete(n.hs, idx)
		}
	}
	delete(n.current, peer)
	ps.lastInit = time.Time{}
	n.wakeLocked()
}

func shortAddr(a string) string {
	if len(a) > 12 {
		return a[:12]
	}
	return a
}

// logf logs through Logf (log.Printf if unset), on a goroutine of its own.
func (n *Node) logf(format string, args ...any) {
	f := n.Logf
	if f == nil {
		f = log.Printf
	}
	n.goLocked(func() { f(format, args...) })
}

// dropStat counts input dropped for one reason since it was last logged.
type dropStat struct {
	at time.Time
	n  int
}

// dropLocked logs why an incoming part or packet from a device was thrown away: once in
// dropEvery for each reason and device, with how many were dropped since.
func (n *Node) dropLocked(ps *peerState, now time.Time, reason, format string, args ...any) {
	if ps == nil {
		return
	}
	if ps.dropLog == nil {
		ps.dropLog = map[string]*dropStat{}
	}
	d := ps.dropLog[reason]
	if d == nil {
		d = &dropStat{}
		ps.dropLog[reason] = d
	}
	d.n++
	if !d.at.IsZero() && now.Sub(d.at) < dropEvery {
		return
	}
	n.logf("p2pact: %s: dropped input: %s: %s (%d since the last log)", shortAddr(ps.addr), reason, fmt.Sprintf(format, args...), d.n)
	d.at, d.n = now, 0
}

func (n *Node) dropPeerLocked(peer string, now time.Time, reason, format string, args ...any) {
	n.dropLocked(n.peers[peer], now, reason, format, args...)
}

func (n *Node) stuckLocked(ps *peerState) bool {
	for _, p := range ps.st.inflight {
		if p.tries >= 4 {
			return true
		}
	}
	return false
}

// maintainLocked runs every second: connect to known devices, keep channels, clean up.
func (n *Node) maintainLocked(now time.Time) {
	if n.paused {
		return
	}
	for _, p := range n.Trust.List() {
		ps := n.peerLocked(p.Addr)
		if ps == nil {
			continue
		}
		n.joinPairLocked(&p)
		s := n.current[p.Addr]
		if s == nil && now.Sub(ps.lastInit) >= autoConnect {
			n.startInitLocked(now, p.Addr, ps, nil)
		}
		if s != nil {
			n.probeLocked(now, p.Addr, ps, s)
		}
	}
	n.unholdLocked(now)
	n.routesLocked(now)
	n.observeLocked(now, false)
	n.reannounceLocked(now)
	for idx, s := range n.sessions {
		if n.current[s.peer] != s && now.Sub(s.lastRecv) > sessionIdle {
			delete(n.sessions, idx)
		}
	}
	for idx, h := range n.hs {
		if now.Sub(h.at) > time.Minute {
			delete(n.hs, idx)
		}
	}
	pruned := false
	for id, inv := range n.invites {
		if now.After(inv.Exp) {
			delete(n.invites, id)
			delete(n.inviteAsk, id)
			pruned = true
			if n.own != nil {
				n.relayLocked(*n.own).leave(id)
			}
		}
	}
	if pruned {
		n.saveInvitesLocked()
	}
}

// Held messages (spec §5): a device's messages wait for its dictionary or its list. That must
// not last: after holdAsk we ask again (its hello, the dictionary); after holdDrop the held
// messages are dropped — the sender resends what matters — and the lists are learnt anew.
var (
	holdAsk  = 15 * time.Second
	holdDrop = 2 * time.Minute
)

func (n *Node) unholdLocked(now time.Time) {
	for peer, ps := range n.peers {
		if len(ps.waiting) == 0 {
			continue
		}
		held := now.Sub(ps.waitSince)
		switch {
		case held >= holdDrop:
			k := len(ps.waiting)
			ps.waiting, ps.fetching, ps.askingInfo = nil, false, false
			ps.dicts, ps.lacks, ps.tried = nil, nil, nil
			n.sendInfoLocked(peer) // ours again: the other side re-learns what we have
			if on := n.OnHeld; on != nil {
				go on(peer, k)
			}
		case held >= holdAsk:
			if len(ps.dicts) == 0 {
				n.askInfoLocked(peer, ps)
			} else {
				ps.tried = nil
				n.drainLocked(peer, ps)
			}
		}
	}
}

// joinPairLocked keeps the pair's relay channel open; a device on the local socket only has none.
func (n *Node) joinPairLocked(p *Peer) {
	if p.localOnly() {
		return
	}
	if r := n.pairRelayLocked(p); r != nil {
		role := "a"
		if p.Addr < n.ID.Addr() {
			role = "b"
		}
		r.join(p.relayChannel(), role)
	}
}

func (n *Node) newIndexLocked() uint32 {
	for {
		i := binary.BigEndian.Uint32(randBytes(4))
		if i != 0 && n.sessions[i] == nil && n.hs[i] == nil {
			return i
		}
	}
}

// wakeLocked asks the service loop to send what was just queued.
func (n *Node) wakeLocked() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

// --- compression (spec §5) ---

// pushLocked queues a message, compressed when worth it: with our dictionary for this device,
// else the newest one it also has. The slot refers to our list at send time: the list changes
// only through event 0.5, which travels in the same order as messages.
// talk: the message is conversation (not tool 0), so it goes to the history (learn.go);
// reply: a result or error, dropped if the other device restarts (§4.2).
func (n *Node) pushLocked(ps *peerState, msg []byte, stream uint64, talk, reply bool) {
	defer n.wakeLocked()
	if n.NoCompression || bootstrap(msg) {
		ps.st.push(msg, false, stream, reply)
		return
	}
	d, slot := n.dicts.pick(ps.addr, ps.dicts, ps.lacks)
	z := compress(msg, d, slot)
	if talk {
		n.learnLocked(ps, msg, d, z)
	}
	if z != nil {
		ps.st.push(z, true, stream, reply)
		return
	}
	ps.st.push(msg, false, stream, reply)
}

// pushRawLocked queues a message as it is: no compression, nothing learnt from it (SendOpts.Raw).
func (n *Node) pushRawLocked(ps *peerState, msg []byte, stream uint64) {
	defer n.wakeLocked()
	ps.st.push(msg, false, stream, false)
}

// inboundLocked decompresses a reassembled message and runs it in order. A missing
// dictionary is not an error: we hold the message and everything after it and ask the sender
// for the dictionary; if we do not know the sender's list yet (it restarted), we wait for its
// hello. While waiting, only replies to our calls (the dictionary among them), hellos and
// dictionary lists run out of order: nothing depends on their order.
func (n *Node) inboundLocked(peer string, msg []byte, zip bool, stream uint64) {
	ps := n.peerLocked(peer)
	if ps == nil {
		return
	}
	if len(ps.waiting) > 0 {
		if plain, err := n.unzipLocked(ps, msg, zip); err == nil && outOfOrder(plain) {
			n.messageLocked(peer, plain, stream)
			n.drainLocked(peer, ps)
			return
		}
	}
	if len(ps.waiting) == 0 {
		ps.waitSince = time.Now()
	}
	ps.waiting = append(ps.waiting, inbound{msg, zip, stream})
	n.drainLocked(peer, ps)
}

// drainLocked runs waiting messages in order until one cannot be decoded yet.
func (n *Node) drainLocked(peer string, ps *peerState) {
	for len(ps.waiting) > 0 {
		w := ps.waiting[0]
		plain, err := n.unzipLocked(ps, w.msg, w.zip)
		switch {
		case errors.Is(err, errNoDict):
			if id := ps.dicts[int(w.msg[0])-1]; len(id) > 0 {
				if !has(ps.tried, id) { // one we could not get: unholdLocked asks again, then drops
					n.fetchDictLocked(peer, ps, id)
				}
				return
			} // a free slot: the sender dropped that dictionary, the message cannot be read
			ps.waiting = ps.waiting[1:]
			if on := n.OnHeld; on != nil {
				go on(peer, 1)
			}
			continue
		case errors.Is(err, errNoList):
			// a sender of an older version compresses its hello too: then we would wait for it
			// forever. Try the dictionaries we have for it — only a hello or a list is taken
			if plain := n.guessBootstrapLocked(ps, w.msg); plain != nil {
				ps.waiting = ps.waiting[1:]
				n.messageLocked(peer, plain, w.stream)
				continue
			}
			n.askInfoLocked(peer, ps)
			return // wait for a hello or 0.5
		}
		ps.waiting = ps.waiting[1:]
		if err == nil {
			n.messageLocked(peer, plain, w.stream)
		} else {
			n.dropLocked(ps, time.Now(), "message undecodable", "%d bytes: %v", len(w.msg), err)
		}
	}
	ps.waiting = nil
}

var errNoList = errors.New("sender dictionary list not received yet")

// guessBootstrapLocked decompresses a message whose slot is beyond the sender's list we know
// with each dictionary the sender may have used for us (the pair's and the common ones); only
// a hello or a dictionary list is accepted, nil — none fits.
func (n *Node) guessBootstrapLocked(ps *peerState, msg []byte) []byte {
	if len(msg) < 2 || msg[0] == 0 {
		return nil
	}
	for _, d := range n.dicts.list(ps.addr) {
		plain, err := decompress(msg, d)
		if err != nil || !bootstrap(plain) {
			continue
		}
		var a []cbor.RawMessage
		if cbor.Unmarshal(plain, &a) == nil {
			return plain
		}
	}
	return nil
}

// askInfoLocked asks the device for its hello (0.2 info) when we hold its messages without
// its list: it may never send the event again on its own. One at a time; a newer device
// answers uncompressed, an older one — with a slot we may guess (guessBootstrapLocked).
func (n *Node) askInfoLocked(peer string, ps *peerState) {
	if ps.askingInfo || time.Since(ps.askedInfo) < 10*time.Second {
		return
	}
	ps.askingInfo, ps.askedInfo = true, time.Now()
	if !n.goLocked(func() {
		ctx, cancel := n.stopContext(30 * time.Second)
		res, err := n.Call(ctx, peer, 0, 2)
		cancel()
		n.mu.Lock()
		defer n.mu.Unlock()
		ps.askingInfo = false
		if err != nil || len(res) < 5 || len(ps.dicts) > 0 {
			return
		}
		_ = cbor.Unmarshal(res[4], &ps.dicts)
		n.fetchNewLocked(peer, ps)
		n.drainLocked(peer, ps)
	}) {
		ps.askingInfo = false
	}
}

// unzipLocked decompresses a message; errNoDict — we lack the dictionary in that slot,
// errNoList — the slot is beyond the list we know.
func (n *Node) unzipLocked(ps *peerState, msg []byte, zip bool) ([]byte, error) {
	if !zip {
		return msg, nil
	}
	if len(msg) < 1 {
		return nil, errShort
	}
	var d *Dict
	if slot := int(msg[0]); slot > 0 {
		if slot > len(ps.dicts) {
			return nil, errNoList
		}
		if d = n.dicts.get(ps.dicts[slot-1], ps.addr); d == nil {
			return nil, errNoDict
		}
	}
	return decompress(msg, d)
}

// bootstrap reports a hello or a dictionary list ([3, 0, 2|5, …]): they carry what the
// receiver needs to decompress, so they always go uncompressed — a device that restarted (and
// lost our list) must be able to read them.
func bootstrap(msg []byte) bool {
	return len(msg) > 3 && msg[1] == 3 && msg[2] == 0 && (msg[3] == 2 || msg[3] == 5)
}

// outOfOrder reports messages that may run out of order: a result or error for our call
// ([1|2, …]), a hello or a dictionary list ([3, 0, 2|5, …]).
func outOfOrder(msg []byte) bool {
	if len(msg) < 2 {
		return false
	}
	return msg[1] == 1 || msg[1] == 2 || (len(msg) > 3 && msg[1] == 3 && msg[2] == 0 && (msg[3] == 2 || msg[3] == 5)) ||
		forwardMsg(msg)
}

// fetchNewLocked asks the device for the newest dictionary in its list that we lack: so it
// can compress with it (only a dictionary both have is used). One at a time; one we could not
// get (the family's, say) is not asked for again.
func (n *Node) fetchNewLocked(peer string, ps *peerState) {
	for _, id := range ps.dicts {
		if len(id) > 0 && n.dicts.get(id, peer) == nil && !has(ps.tried, id) {
			n.fetchDictLocked(peer, ps, id)
			return
		}
	}
}

// fetchDictLocked asks the device for dictionary id: one it compressed a waiting message
// with (it has it), or a new one in its list. What we get belongs to the pair with it.
func (n *Node) fetchDictLocked(peer string, ps *peerState, id []byte) {
	if ps.fetching {
		return
	}
	ps.fetching = true
	if !n.goLocked(func() {
		var d *Dict
		for try := 0; try < 3 && d == nil; try++ {
			ctx, cancel := n.stopContext(30 * time.Second)
			res, err := n.Call(ctx, peer, 0, 5, id)
			cancel()
			var raw []byte
			if err != nil || len(res) == 0 || cbor.Unmarshal(res[0], &raw) != nil || !bytes.Equal(DictID(raw), id) {
				continue
			}
			d, _ = NewDict(raw)
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		ps.fetching = false
		if d != nil {
			d.peer = peer
			if n.addDictLocked(d) != nil { // could not store it: do not ask again and again
				d = nil
			}
		}
		if d == nil {
			// not dropped at once even if a message waits for it: it stays held, unholdLocked asks
			// again after holdAsk and drops it after holdDrop, telling the application (OnHeld)
			ps.tried = append(ps.tried, id)
		}
		n.drainLocked(peer, ps)
		n.fetchNewLocked(peer, ps)
	}) {
		ps.fetching = false
	}
}

// stoppedLocked tells whether Close has started.
func (n *Node) stoppedLocked() bool {
	select {
	case <-n.stop:
		return true
	default:
		return false
	}
}

// goLocked runs f in the background and Close waits for it; once the node is closing nothing
// starts (false). Under n.mu: Close stops the node before it takes the lock.
func (n *Node) goLocked(f func()) bool {
	select {
	case <-n.stop:
		return false
	default:
	}
	n.wg.Add(1)
	go func() { defer n.wg.Done(); f() }()
	return true
}

// stopContext is a context that ends after d or when the node closes.
func (n *Node) stopContext(d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	go func() {
		select {
		case <-n.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// dictHandler serves 0.5 dict [id] → dictionary bytes. A device that asks lacks it, so we
// stop compressing with it for that device (this reply included) until it announces again.
func (n *Node) dictHandler(peer string, args []cbor.RawMessage) ([]any, error) {
	var id []byte
	if len(args) < 1 || cbor.Unmarshal(args[0], &id) != nil {
		return nil, &Error{Code: ErrBadArgs, Text: "dictionary id required"}
	}
	if n.AllowDict != nil && !n.AllowDict(peer, id) {
		return nil, &Error{Code: ErrForbidden, Text: "dictionary is for the family only"}
	}
	n.mu.Lock()
	if ps := n.peers[peer]; ps != nil {
		ps.lacks = append(ps.lacks, id)
	}
	d := n.dicts.get(id, peer)
	n.mu.Unlock()
	if d == nil {
		return nil, &Error{Code: ErrNotFound, Text: "no such dictionary"}
	}
	return []any{d.Raw}, nil
}

// AddDict stores a new (newest) common dictionary and announces it to all known devices
// (event 0.5).
func (n *Node) AddDict(raw []byte) error {
	d, err := NewDict(raw)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.addDictLocked(d)
}

// addDictLocked stores a dictionary and announces the new list to the devices that see it:
// all for a common one, the pair's device for its own. Only over a live session: a new one
// starts with our hello, which carries the list, and a queued announcement would open it
// early, without the message the session is for.
func (n *Node) addDictLocked(d *Dict) error {
	if err := n.dicts.add(d); err != nil {
		return err
	}
	for _, p := range n.Trust.List() {
		if !d.visible(p.Addr) || n.current[p.Addr] == nil {
			continue
		}
		if ps := n.peerLocked(p.Addr); ps != nil {
			msg, _ := cbor.Marshal([]any{3, 0, 5, n.dicts.ids(p.Addr)})
			ps.st.push(msg, false, 0, false)
		}
	}
	n.wakeLocked()
	return nil
}

// Dicts lists the dictionary ids peer sees, newest first.
func (n *Node) Dicts(peer string) [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dicts.ids(peer)
}
