// Package bridge is Falcon's own SIP and audio path, in the Falcon binary.
//
// The operator adds Falcon to the switch twice: as a carrier at the front
// of the route, and as a customer whose routes are the real vendors. Each
// INVITE is screened once. A clean call gets 503 before answer, the switch
// moves to its next vendor, and Falcon is out of the call. A call worth
// hearing is bridged back to the switch that sent it, or to a vendor named
// by a tech prefix. Falcon relays the audio, records both sides in stereo,
// and listens for false answer supervision.
//
// The bridge never creates a false answer of its own. It answers the
// switch only after the far end answers, passes ringing and early audio,
// ends one leg the moment the other ends, ends a call whose audio stops,
// and caps every call's length.
package bridge

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/callerapi/falcon/internal/httpapi"
	"github.com/callerapi/falcon/internal/media"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/sipguard"
	"github.com/callerapi/falcon/internal/store"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// sipgo refuses to send a UDP message over 1300 bytes. Switches send
// signed INVITEs larger than that as fragmented UDP, and the bridge reads
// them, so it must write them back the same way. 65507 is the largest
// UDP payload; sipgo subtracts 200 from the limit.
func init() {
	sip.UDPMTUSize = 65507 + 200
}

// Screener scores an INVITE. *httpapi.Server satisfies it.
type Screener interface {
	Screen(ctx context.Context, req httpapi.ScreenRequest) (score.Result, error)
}

// Controls are the runtime settings read on each call. *httpapi.Server
// satisfies it, so a change in the dashboard applies to the next INVITE.
type Controls interface {
	Mode(ctx context.Context) string
	FASMode(ctx context.Context) string
	Sampling(ctx context.Context) (fanoutEvery, cleanEvery int)
	CarryAll(ctx context.Context) bool
}

// Sink takes a finished recording into the voice pipeline, and tells the open
// pages about a false answer. *httpapi.Server satisfies it.
type Sink interface {
	IngestRecording(ctx context.Context, rec media.Recording)
	CallChanged(kind string, eventID int64, callID string)
}

// CallLog keeps bridged calls and reads routes. *store.SQLite satisfies it.
type CallLog interface {
	InsertMediaCall(ctx context.Context, m store.MediaCall) (int64, error)
	UpdateMediaCall(ctx context.Context, m store.MediaCall) error
	Routes(ctx context.Context) ([]store.Route, error)
	EventByCallID(ctx context.Context, callID string) (store.Event, bool, error)
	NoteReason(ctx context.Context, eventID int64, reason score.Reason) error
	SetOutcome(ctx context.Context, callID string, o store.Outcome) (store.Event, error)
	SaveLiveCall(ctx context.Context, c store.LiveCall) error
	DeleteLiveCall(ctx context.Context, callID string) error
	LiveCalls(ctx context.Context) ([]store.LiveCall, error)
}

// Config is the bridge setup.
type Config struct {
	Listen         string
	Peers          []netip.Prefix
	MediaIP        string
	RTPPortMin     int
	RTPPortMax     int
	MaxCalls       int
	MaxDuration    time.Duration
	RTPTimeout     time.Duration
	ScreenTimeout  time.Duration
	RecordingsDir  string
	RecordMax      int
	FASHold        time.Duration
	FASMaxRingback time.Duration
	// PassStatus is the answer to a call Falcon does not carry. 503 makes
	// every switch move to the next vendor.
	PassStatus int
	// Direction is auto, inbound, or outbound. Auto leaves each call to
	// X-Falcon-Direction, or to the screen.
	Direction string
	Version   string
	InstallID string
}

// Server is the bridge.
type Server struct {
	cfg    Config
	screen Screener
	ctl    Controls
	sink   Sink
	calls  CallLog
	policy Policy
	routes routeTable
	ports  *media.Allocator

	ua  *sipgo.UserAgent
	srv *sipgo.Server
	cli *sipgo.Client
	dua *sipgo.DialogUA

	udp net.PacketConn
	tcp net.Listener

	mu      sync.Mutex
	closing bool
	byID    map[string]*call
	pending map[string]pendingLeg
	active  atomic.Int64
	dropped atomic.Uint64
	local   sync.Map
	ctx     context.Context
	// wg counts calls until their row is stored. setups counts INVITE
	// handlers, which end after a ringing far end answers its CANCEL.
	wg     sync.WaitGroup
	setups sync.WaitGroup
}

// setupDrain bounds how long shutdown waits for ringing legs to be
// cancelled before the SIP stack closes. With a long ScreenTimeout it waits
// longer, for the calls that are still being screened.
const setupDrain = 3 * time.Second

// tcpTimeout bounds a TCP connect, and a write to a peer that reads nothing.
// Each new write to that peer starts the time again for the ones that wait.
const tcpTimeout = 5 * time.Second

// tcpTransport is the TCP side of sipgo. Each connection that Falcon opens
// leaves from the address it listens on, because a switch knows Falcon by it.
// By default a connect takes up to a minute, and a write has no limit.
func tcpTransport(listen net.Addr) *sip.TransportTCP {
	from := *listen.(*net.TCPAddr)
	from.Port = 0
	return &sip.TransportTCP{
		WriteTimeout: tcpTimeout,
		DialerCreate: func(net.Addr) net.Dialer { return net.Dialer{Timeout: tcpTimeout, LocalAddr: &from} },
	}
}

// fromFalcon builds a request that Falcon starts. Over UDP it leaves from the
// SIP port. Over TCP it must not name that port: sipgo then takes any
// connection that a switch opened to it, whatever the destination is.
func fromFalcon(c *sipgo.Client, req *sip.Request) error {
	err := sipgo.ClientRequestBuild(c, req)
	if sip.IsReliable(req.Transport()) {
		req.Laddr = sip.Addr{}
	}
	return err
}

// New binds the SIP sockets so a bad address fails at start.
func New(cfg Config, screen Screener, ctl Controls, sink Sink, calls CallLog) (*Server, error) {
	if screen == nil || ctl == nil || calls == nil {
		return nil, errors.New("bridge: screener, controls, and call log are required")
	}
	if cfg.PassStatus < 400 || cfg.PassStatus > 699 {
		cfg.PassStatus = 503
	}
	if cfg.ScreenTimeout <= 0 {
		cfg.ScreenTimeout = 2 * time.Second
	}
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = 1000
	}
	s := &Server{
		cfg: cfg, screen: screen, ctl: ctl, sink: sink, calls: calls,
		ports:   media.NewAllocator("", cfg.RTPPortMin, cfg.RTPPortMax),
		byID:    map[string]*call{},
		pending: map[string]pendingLeg{},
	}
	udp, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("bridge udp: %w", err)
	}
	tcp, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("bridge tcp: %w", err)
	}
	s.udp, s.tcp = udp, tcp
	quiet := sipLogger()
	defaultSIPLogger.Do(func() { sip.SetDefaultLogger(quiet) })
	ua, err := sipgo.NewUA(
		sipgo.WithUserAgent("Falcon/"+cfg.Version),
		sipgo.WithUserAgentTransactionLayerOptions(sip.WithTransactionLayerLogger(quiet), sip.WithTransactionLayerUnhandledResponseHandler(sipguard.UnhandledResponse)),
		sipgo.WithUserAgentTransportLayerOptions(sip.WithTransportLayerLogger(quiet), sipguard.TransportLayerOption(),
			sip.WithTransportLayerTransports(sip.TransportsConfig{TCP: tcpTransport(tcp.Addr())})),
	)
	if err != nil {
		s.closeSockets()
		return nil, err
	}
	srv, err := sipgo.NewServer(ua, sipgo.WithServerLogger(quiet))
	if err != nil {
		s.closeSockets()
		return nil, err
	}
	host, port := s.viaAddr()
	cli, err := sipgo.NewClient(ua, sipgo.WithClientLogger(quiet), sipgo.WithClientHostname(host), sipgo.WithClientPort(port), sipgo.WithClientConnectionAddr(udp.LocalAddr().String()))
	if err != nil {
		s.closeSockets()
		return nil, err
	}
	s.ua, s.srv, s.cli = ua, srv, cli
	ua.TransportLayer().OnMessage(s.onAnswer)
	s.dua = &sipgo.DialogUA{Client: cli, ContactHDR: sip.ContactHeader{Address: sip.Uri{Scheme: "sip", User: "falcon", Host: host, Port: port}}}
	srv.OnInvite(s.onInvite)
	srv.OnAck(s.onAck)
	srv.OnBye(s.onBye)
	srv.OnOptions(s.onOptions)
	srv.OnUpdate(s.onInDialog)
	srv.OnInfo(s.onInDialog)
	srv.OnNotify(s.onInDialog)
	srv.OnCancel(func(req *sip.Request, tx sip.ServerTransaction) {
		// A CANCEL that matched an INVITE was answered by the transaction
		// layer. This one matched nothing.
		_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
	})
	return s, nil
}

func (s *Server) closeSockets() {
	if s.udp != nil {
		_ = s.udp.Close()
	}
	if s.tcp != nil {
		_ = s.tcp.Close()
	}
}

// defaultSIPLogger sets the sipgo package logger once per process. Do not
// replace it with slog.SetDefault: that would send Falcon's own log.Printf
// lines through the Error only handler.
var defaultSIPLogger sync.Once

// sipLogger returns the logger for sipgo. It prints errors only, through
// sipguard.LogHandler. The process log adds the time.
func sipLogger() *slog.Logger {
	text := slog.NewTextHandler(logWriter{}, &slog.HandlerOptions{
		Level: slog.LevelError,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})
	return slog.New(sipguard.NewLogHandler(text, sipguard.ParseLogEvery))
}

// logWriter sends sipgo errors to the process log.
type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	log.Printf("falcon bridge: %s", strings.TrimSpace(string(p)))
	return len(p), nil
}

// Serve runs until ctx ends, then hangs up every bridged call on both
// legs so nothing stays billed after a restart.
func (s *Server) Serve(ctx context.Context) error {
	s.ctx = ctx
	if err := s.ReloadRoutes(ctx); err != nil {
		log.Printf("falcon bridge: routes: %v", err)
	}
	leftover := s.leftovers(ctx)
	go func() { _ = s.srv.ServeUDP(s.udp) }()
	go func() { _ = s.srv.ServeTCP(s.tcp) }()
	go s.sweep(ctx)
	go s.hangUpLeftovers(ctx, leftover)
	<-ctx.Done()
	s.mu.Lock()
	s.closing = true
	calls := make([]*call, 0, len(s.byID))
	seen := map[*call]bool{}
	for _, c := range s.byID {
		if !seen[c] {
			seen[c] = true
			calls = append(calls, c)
		}
	}
	s.mu.Unlock()
	// All at once: a caller that never sent its ACK takes 5 seconds. s.wg does
	// not cover this wait: a far end that hangs up at the same time can tear
	// the call down while the BYE from here is still open.
	var ends sync.WaitGroup
	for _, c := range calls {
		ends.Go(func() { c.hangup(endShutdown) })
	}
	ends.Wait()
	s.wg.Wait()
	drained := make(chan struct{})
	go func() { s.setups.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(max(setupDrain, s.cfg.ScreenTimeout+time.Second)):
	}
	s.closeSockets()
	_ = s.ua.Close()
	return nil
}

// track adds one to the counter unless shutdown has started. Shutdown
// sets closing under the same lock before it waits, so no Add races a Wait.
func (s *Server) track(wg *sync.WaitGroup) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	wg.Add(1)
	return true
}

// Active is how many calls are bridged now.
func (s *Server) Active() int { return int(s.active.Load()) }

// Capacity is how many calls the port range and the cap allow.
func (s *Server) Capacity() int {
	byPorts := s.ports.Capacity() / 2
	if s.cfg.MaxCalls < byPorts {
		return s.cfg.MaxCalls
	}
	return byPorts
}

// Dropped counts requests from addresses outside the peer list.
func (s *Server) Dropped() uint64 { return s.dropped.Load() }

// UDPAddr is the bound SIP address. Tests bind port 0.
func (s *Server) UDPAddr() net.Addr { return s.udp.LocalAddr() }

// ReloadRoutes rereads vendor routes from the store.
func (s *Server) ReloadRoutes(ctx context.Context) error {
	routes, err := s.calls.Routes(ctx)
	if err != nil {
		return err
	}
	s.routes.set(routes)
	return nil
}

func (s *Server) allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	if len(s.cfg.Peers) == 0 {
		return addr.IsLoopback()
	}
	for _, p := range s.cfg.Peers {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func peerAddr(req *sip.Request) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(req.Source())
	return ap, err == nil
}

func (s *Server) admit(req *sip.Request) (netip.AddrPort, bool) {
	ap, ok := peerAddr(req)
	if !ok || !s.allowed(ap.Addr()) {
		n := s.dropped.Add(1)
		if n == 1 || n%1000 == 0 {
			log.Printf("falcon bridge: dropped %d requests from addresses outside FALCON_SIP_PEERS (last %s)", n, req.Source())
		}
		return ap, false
	}
	return ap, true
}

func (s *Server) onOptions(req *sip.Request, tx sip.ServerTransaction) {
	if _, ok := s.admit(req); !ok {
		return
	}
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	res.AppendHeader(sip.NewHeader("Accept", "application/sdp"))
	res.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO"))
	_ = tx.Respond(res)
}

// viaAddr is the host and port Falcon names in Via and Contact.
func (s *Server) viaAddr() (string, int) {
	host, portText, _ := net.SplitHostPort(s.udp.LocalAddr().String())
	port, _ := strconv.Atoi(portText)
	if s.cfg.MediaIP != "" {
		return s.cfg.MediaIP, port
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		return host, port
	}
	return outboundIP(""), port
}

// mediaHost is the address Falcon puts in SDP for a call from peer.
func (s *Server) mediaHost(peer netip.Addr) string {
	if s.cfg.MediaIP != "" {
		return s.cfg.MediaIP
	}
	host, _, _ := net.SplitHostPort(s.udp.LocalAddr().String())
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		return host
	}
	key := peer.String()
	if v, ok := s.local.Load(key); ok {
		return v.(string)
	}
	ip := outboundIP(key)
	s.local.Store(key, ip)
	return ip
}

// outboundIP is the local address the kernel would use to reach target.
// A UDP dial sends nothing.
func outboundIP(target string) string {
	if target == "" {
		target = "192.0.2.1"
	}
	conn, err := net.Dial("udp", net.JoinHostPort(target, "9"))
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	host, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	return host
}

// register makes a call known by these ids. It returns false once shutdown
// has read the list of calls.
func (s *Server) register(c *call, ids ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if id != "" {
			s.byID[id] = c
		}
	}
	return !s.closing
}

func (s *Server) unregister(ids ...string) {
	s.mu.Lock()
	for _, id := range ids {
		delete(s.byID, id)
	}
	s.mu.Unlock()
}

func (s *Server) lookup(callID string) *call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[callID]
}

func callIDOf(m sip.Message) string {
	if h := m.CallID(); h != nil {
		return string(*h)
	}
	return ""
}

func (s *Server) onAck(req *sip.Request, tx sip.ServerTransaction) {
	if c := s.lookup(callIDOf(req)); c != nil {
		c.ack(req, tx)
	}
}

func (s *Server) onBye(req *sip.Request, tx sip.ServerTransaction) {
	c := s.lookup(callIDOf(req))
	if c == nil {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	c.bye(req, tx)
}

// onAnswer sees each 200 to an INVITE. When a proxy rings two phones and both
// answer, sipgo takes the second 200 for a copy of the first one. The second
// phone would get no ACK and no BYE, and stay up for 32 seconds.
func (s *Server) onAnswer(m sip.Message) {
	ok, isRes := m.(*sip.Response)
	if !isRes || !ok.IsSuccess() || ok.CSeq() == nil || ok.CSeq().MethodName != sip.INVITE {
		return
	}
	if c := s.lookup(callIDOf(ok)); c != nil {
		go c.hangupLoser(ok) // This is the read loop of sipgo.
	}
}

// onInDialog answers UPDATE, INFO, and NOTIFY inside a bridged call. A
// session refresh with SDP gets the leg's current SDP back, so timers on
// either side keep the call up without renegotiating the bridge.
func (s *Server) onInDialog(req *sip.Request, tx sip.ServerTransaction) {
	c := s.lookup(callIDOf(req))
	if c == nil {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	c.refresh(req, tx)
}

// loopKey is a pending outbound leg's identity. A loop is the switch
// routing Falcon's own outbound leg back to Falcon.
func loopKey(from, to string) string { return from + "\x00" + to }

// pendingLeg is a leg B that rings, and the call that sent it.
type pendingLeg struct {
	at   time.Time
	call *call
}

func (s *Server) markPending(key string, c *call) {
	s.mu.Lock()
	s.pending[key] = pendingLeg{at: time.Now(), call: c}
	s.mu.Unlock()
}

// sendsElsewhere is true when a route sends the call to an address other
// than the switch that sent it. A call that comes back on such a route is
// a new call, for example to a DID behind Falcon, not a loop.
func sendsElsewhere(route *store.Route, peer netip.AddrPort) bool {
	if route == nil {
		return false
	}
	t := strings.TrimSpace(route.Target)
	if t == "" {
		return false
	}
	host, _, err := net.SplitHostPort(t)
	if err != nil {
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && a.Unmap() == peer.Addr().Unmap() {
		return false
	}
	return true
}

func (s *Server) clearPending(key string) {
	s.mu.Lock()
	delete(s.pending, key)
	s.mu.Unlock()
}

// loopOf reports a call that Falcon itself sent, and the call that sent
// it while that leg still rings.
func (s *Server) loopOf(req *sip.Request) (bool, *call) {
	from, to := "", ""
	if f := req.From(); f != nil {
		from = f.Address.User
	}
	if t := req.To(); t != nil {
		to = t.Address.User
	}
	s.mu.Lock()
	p, ok := s.pending[loopKey(from, to)]
	s.mu.Unlock()
	if ok && time.Since(p.at) < 10*time.Second {
		return true, p.call
	}
	if h := req.GetHeader("X-Falcon-Leg"); h != nil && strings.HasPrefix(h.Value(), legPrefix(s.cfg.InstallID)) {
		return true, nil
	}
	return false, nil
}

func legPrefix(installID string) string {
	if len(installID) > 8 {
		installID = installID[:8]
	}
	return "f" + installID
}

// sweep forgets loop markers that outlived their call setup.
func (s *Server) sweep(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			for k, p := range s.pending {
				if time.Since(p.at) > time.Minute {
					delete(s.pending, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

// respond sends a final answer to an INVITE Falcon does not carry, with
// the X-Falcon headers so the switch logs why.
func respond(req *sip.Request, tx sip.ServerTransaction, status int, reason string, headers map[string]string) {
	res := sip.NewResponseFromRequest(req, status, reason, nil)
	for k, v := range headers {
		if strings.HasPrefix(k, "X-Falcon-") && v != "" {
			res.AppendHeader(sip.NewHeader(k, oneLine(v)))
		}
	}
	_ = tx.Respond(res)
}

func oneLine(v string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(v))
}

func reasonPhrase(status int) string {
	switch status {
	case 404:
		return "Not Found"
	case 408:
		return "Request Timeout"
	case 480:
		return "Temporarily Unavailable"
	case 482:
		return "Loop Detected"
	case 483:
		return "Too Many Hops"
	case 486:
		return "Busy Here"
	case 487:
		return "Request Terminated"
	case 488:
		return "Not Acceptable Here"
	case 500:
		return "Server Internal Error"
	case 503:
		return "Service Unavailable"
	case 603:
		return "Decline"
	}
	return "Error"
}
