package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/httpapi"
	"github.com/callerapi/falcon/internal/media"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/sipmsg"
	"github.com/callerapi/falcon/internal/store"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// fakeScreen returns a fixed decision and stores the event the way the
// real screener does, so the bridge can join its row by Call-ID.
type fakeScreen struct {
	db     *store.SQLite
	action score.Action
	held   string
	before func()
	mu     sync.Mutex
	last   httpapi.ScreenRequest
}

func (f *fakeScreen) Screen(ctx context.Context, req httpapi.ScreenRequest) (score.Result, error) {
	f.mu.Lock()
	f.last = req
	before := f.before
	f.mu.Unlock()
	if before != nil {
		before()
	}
	if err := ctx.Err(); err != nil {
		return score.Result{}, err
	}
	callID := ""
	for _, line := range strings.Split(req.RawSIP, "\n") {
		if name, val, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "call-id") {
			callID = strings.TrimSpace(val)
		}
	}
	_, _ = f.db.Insert(ctx, store.Event{ReceivedAt: time.Now().UTC(), Action: f.action, CallID: callID, From: "+13125550188", To: "+14155550100"})
	res := score.Result{Action: f.action, Headers: map[string]string{"X-Falcon-Action": string(f.action)}}
	if f.held != "" {
		res.Action = score.ActionAllow
		res.Headers["X-Falcon-Monitor"] = f.held
	}
	if f.action == score.ActionReject && f.held == "" {
		res.SIPStatus, res.SIPReason = 603, "Decline"
	}
	return res, nil
}

type fakeControls struct {
	mode, fasMode string
	carryAll      bool
	beforeConnect func() // runs between Falcon's ACK and its answer to the caller
}

func (c fakeControls) Mode(context.Context) string { return c.mode }
func (c fakeControls) FASMode(context.Context) string {
	if c.beforeConnect != nil {
		c.beforeConnect()
	}
	return c.fasMode
}
func (c fakeControls) Sampling(context.Context) (int, int) { return 0, 0 }
func (c fakeControls) CarryAll(context.Context) bool       { return c.carryAll }

type captureSink struct {
	mu   sync.Mutex
	recs []media.Recording
	told []string
}

func (c *captureSink) CallChanged(kind string, eventID int64, callID string) {
	c.mu.Lock()
	c.told = append(c.told, fmt.Sprint(kind, " ", eventID, " ", callID))
	c.mu.Unlock()
}

func (c *captureSink) IngestRecording(_ context.Context, rec media.Recording) {
	c.mu.Lock()
	c.recs = append(c.recs, rec)
	c.mu.Unlock()
}

type harness struct {
	t      *testing.T
	db     *store.SQLite
	br     *Server
	sink   *captureSink
	screen *fakeScreen
	sw     *fakeSwitch
	dir    string
	cancel context.CancelFunc
	done   chan struct{}
}

type options struct {
	action     score.Action
	held       string
	mode       string
	fasMode    string
	rtpTimeout time.Duration
	screenTime time.Duration
	peers      []netip.Prefix
	carryAll   bool
	direction  string
	calls      func(*store.SQLite) CallLog
	network    string // of the switch: udp or tcp
	host       string // that Falcon listens on

	beforeConnect func()
}

var portBase = 43000

// nextPorts moves portBase to the next 200 RTP ports. It starts again before
// 65535, so that one process can run the tests many times.
func nextPorts() {
	if portBase += 200; portBase > 65000 {
		portBase = 43000
	}
}

func newHarness(t *testing.T, o options) *harness {
	t.Helper()
	if o.mode == "" {
		o.mode = "enforce"
	}
	if o.fasMode == "" {
		o.fasMode = "monitor"
	}
	if o.rtpTimeout == 0 {
		o.rtpTimeout = 30 * time.Second
	}
	if o.screenTime == 0 {
		o.screenTime = time.Second
	}
	if o.network == "" {
		o.network = "udp"
	}
	if o.host == "" {
		o.host = "127.0.0.1"
	}
	if o.peers == nil {
		o.peers = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
	dir := t.TempDir()
	db, err := store.OpenSQLite(filepath.Join(dir, "falcon.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, db: db, sink: &captureSink{}, dir: filepath.Join(dir, "recordings"), done: make(chan struct{})}
	h.screen = &fakeScreen{db: db, action: o.action, held: o.held}
	calls := CallLog(db)
	if o.calls != nil {
		calls = o.calls(db)
	}
	mediaIP := o.host
	if mediaIP == "0.0.0.0" {
		mediaIP = "127.0.0.1"
	}
	nextPorts()
	br := newBridge(t, Config{
		Listen: o.host, Peers: o.peers, MediaIP: mediaIP,
		RTPPortMin: portBase, RTPPortMax: portBase + 199, MaxCalls: 20,
		MaxDuration: time.Hour, RTPTimeout: o.rtpTimeout, ScreenTimeout: o.screenTime,
		RecordingsDir: h.dir, RecordMax: 120, FASHold: 1500 * time.Millisecond, FASMaxRingback: 2 * time.Second,
		PassStatus: 503, Direction: o.direction, Version: "test", InstallID: "0123456789abcdef",
	}, h.screen, fakeControls{mode: o.mode, fasMode: o.fasMode, carryAll: o.carryAll, beforeConnect: o.beforeConnect}, h.sink, calls)
	h.br = br
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { _ = br.Serve(ctx); close(h.done) }()
	h.sw = newFakeSwitch(t, o.network)
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(10 * time.Second):
			t.Error("bridge did not stop")
		}
		h.sw.close()
		_ = db.Close()
	})
	// A call sent before sipgo serves the socket of the switch fails: sipgo
	// then binds the same port a second time.
	waitFor(t, "SIP sockets", 2*listenWait, func() bool {
		_, err := h.sw.ua.TransportLayer().GetConnection("udp", h.sw.addr)
		return (err == nil || o.network == "tcp") && br.listening(ctx)
	})
	return h
}

// newBridge listens on one port for UDP and TCP, as a real install does.
// cfg.Listen has only the host. A port that is free for one can be taken for
// the other, so newBridge tries again.
func newBridge(t *testing.T, cfg Config, screen Screener, ctl Controls, sink Sink, calls CallLog) (br *Server) {
	t.Helper()
	host := cfg.Listen
	waitFor(t, "a port that is free for UDP and TCP", 5*time.Second, func() bool {
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(free.Addr().String())
		_ = free.Close()
		cfg.Listen = net.JoinHostPort(host, port)
		br, err = New(cfg, screen, ctl, sink, calls)
		return err == nil
	})
	return br
}

func (h *harness) bridgeAddr() string {
	host, port := h.br.viaAddr()
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// route sends the calls of the test number to target.
func (h *harness) route(target string) {
	h.t.Helper()
	if _, err := h.db.PutRoute(context.Background(), store.Route{Prefix: "+1", Label: "far end", Carry: store.CarryAll, Target: target}); err != nil {
		h.t.Fatal(err)
	}
	if err := h.br.ReloadRoutes(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// fakeSwitch is a class 4 switch on loopback: it originates leg A to the
// bridge and terminates the leg the bridge sends back.
type fakeSwitch struct {
	t     *testing.T
	ua    *sipgo.UserAgent
	srv   *sipgo.Server
	cli   *sipgo.Client
	dua   *sipgo.DialogUA
	conn  io.Closer
	addr  string
	proto string // udp or tcp
	onB   func(in *inbound)
	onBye func(bye *sip.Request) // runs before the switch answers a BYE
	onAck func(ack *sip.Request)
	legBs chan *inbound
	byes  chan *sip.Request
	mu    sync.Mutex
	dlgB  map[string]*sipgo.DialogServerSession
	dlgA  map[string]*sipgo.DialogClientSession
}

type inbound struct {
	req *sip.Request
	tx  sip.ServerTransaction
	dlg *sipgo.DialogServerSession
}

func newFakeSwitch(t *testing.T, proto string) *fakeSwitch {
	ua, _ := sipgo.NewUA(sipgo.WithUserAgent("FakeSwitch"))
	srv, _ := sipgo.NewServer(ua)
	var conn io.Closer
	var addr string
	var serve func() error
	client := []sipgo.ClientOption{sipgo.WithClientHostname("127.0.0.1")}
	if proto == "tcp" {
		// Calls to Falcon leave from another port, as those of a real switch.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conn, addr, serve = ln, ln.Addr().String(), func() error { return srv.ServeTCP(ln) }
	} else {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conn, addr, serve = udp, udp.LocalAddr().String(), func() error { return srv.ServeUDP(udp) }
		client = append(client, sipgo.WithClientConnectionAddr(addr))
	}
	_, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	cli, _ := sipgo.NewClient(ua, append(client, sipgo.WithClientPort(port))...)
	sw := &fakeSwitch{
		t: t, ua: ua, srv: srv, cli: cli, conn: conn, addr: addr, proto: proto,
		dua:   &sipgo.DialogUA{Client: cli, ContactHDR: sip.ContactHeader{Address: sip.Uri{Scheme: "sip", User: "switch", Host: "127.0.0.1", Port: port}}},
		legBs: make(chan *inbound, 4), byes: make(chan *sip.Request, 8),
		dlgB: map[string]*sipgo.DialogServerSession{}, dlgA: map[string]*sipgo.DialogClientSession{},
	}
	srv.OnInvite(func(req *sip.Request, tx sip.ServerTransaction) {
		dlg, err := sw.dua.ReadInvite(req, tx)
		if err != nil {
			t.Errorf("switch read invite: %v", err)
			return
		}
		sw.mu.Lock()
		sw.dlgB[callIDOf(req)] = dlg
		sw.mu.Unlock()
		in := &inbound{req: req, tx: tx, dlg: dlg}
		sw.legBs <- in
		if sw.onB != nil {
			sw.onB(in)
		}
	})
	srv.OnAck(func(req *sip.Request, tx sip.ServerTransaction) {
		if sw.onAck != nil {
			sw.onAck(req)
		}
		sw.mu.Lock()
		dlg := sw.dlgB[callIDOf(req)]
		sw.mu.Unlock()
		if dlg != nil {
			_ = dlg.ReadAck(req, tx)
		}
	})
	srv.OnBye(func(req *sip.Request, tx sip.ServerTransaction) {
		if sw.onBye != nil {
			sw.onBye(req)
		}
		sw.mu.Lock()
		b, a := sw.dlgB[callIDOf(req)], sw.dlgA[callIDOf(req)]
		sw.mu.Unlock()
		switch {
		case b != nil:
			_ = b.ReadBye(req, tx)
		case a != nil:
			_ = a.ReadBye(req, tx)
		default:
			_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "No", nil))
		}
		sw.byes <- req
	})
	go func() { _ = serve() }()
	return sw
}

func (sw *fakeSwitch) close() {
	_ = sw.conn.Close()
	_ = sw.ua.Close()
}

// call sends leg A to the bridge. It returns the dialog and the responses.
func (sw *fakeSwitch) call(ctx context.Context, bridge string, rtpPort int, extra ...sip.Header) (*sipgo.DialogClientSession, []int, error) {
	dlg, err := sw.invite(ctx, bridge, rtpPort, extra...)
	if err != nil {
		return nil, nil, err
	}
	var codes []int
	err = sw.waitAnswer(ctx, dlg, func(code int) { codes = append(codes, code) })
	return dlg, codes, err
}

// waitAnswer reads the responses to leg A until the final one, also after the
// 11 that sipgo's WaitAnswer takes. When ctx ends it sends the CANCEL itself:
// that of WaitAnswer can crash the process when the switch closes before Falcon
// answered it, as at the end of a test.
func (sw *fakeSwitch) waitAnswer(ctx context.Context, dlg *sipgo.DialogClientSession, on func(code int)) error {
	answer, end := context.WithCancelCause(context.Background())
	defer end(nil)
	stop := context.AfterFunc(ctx, func() {
		time.AfterFunc(5*time.Second, func() { end(sipgo.WaitAnswerForceCancelErr) })
		_, _ = sw.cli.Do(answer, cancelOf(dlg.InviteRequest))
	})
	defer stop()
	seen := 0
	opts := sipgo.AnswerOptions{OnResponse: func(res *sip.Response) error {
		seen++
		on(res.StatusCode)
		return nil
	}}
	err := dlg.WaitAnswer(answer, opts)
	for err != nil && seen > 10 && dlg.InviteResponse.IsProvisional() {
		seen = 0
		err = dlg.WaitAnswer(answer, opts)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// invite sends the INVITE of leg A.
func (sw *fakeSwitch) invite(ctx context.Context, bridge string, rtpPort int, extra ...sip.Header) (*sipgo.DialogClientSession, error) {
	host, portText, _ := net.SplitHostPort(bridge)
	port, _ := strconv.Atoi(portText)
	req := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", User: "+14155550100", Host: host, Port: port})
	fromParams := sip.NewParams()
	fromParams.Add("tag", sip.GenerateTagN(8))
	req.AppendHeader(&sip.FromHeader{DisplayName: "Caller", Address: sip.Uri{Scheme: "sip", User: "+13125550188", Host: "127.0.0.1"}, Params: fromParams})
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: "+14155550100", Host: host}, Params: sip.NewParams()})
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.AppendHeader(sip.NewHeader("P-Asserted-Identity", "<sip:+13125550188@127.0.0.1>"))
	for _, h := range extra {
		req.AppendHeader(h)
	}
	// sipgo picks a random number, which can be 0. No request is older then.
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.INVITE})
	req.SetBody(sdpFor(rtpPort))
	req.SetTransport(strings.ToUpper(sw.proto))
	dlg, err := sw.dua.WriteInvite(ctx, req)
	if err != nil {
		return nil, err
	}
	sw.mu.Lock()
	sw.dlgA[callIDOf(req)] = dlg
	sw.mu.Unlock()
	return dlg, nil
}

func sdpFor(port int) []byte {
	return []byte("v=0\r\no=sw 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) +
		" RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n")
}

// endpoint is one side's RTP socket.
type endpoint struct {
	conn *net.UDPConn
	got  chan int
}

func newEndpoint(t *testing.T) *endpoint {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e := &endpoint{conn: c, got: make(chan int, 4096)}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case e.got <- n:
			default:
			}
		}
	}()
	t.Cleanup(func() { _ = c.Close() })
	return e
}

func (e *endpoint) port() int { return e.conn.LocalAddr().(*net.UDPAddr).Port }

// send plays samples to the bridge port in 20 ms packets at real time.
func (e *endpoint) send(to int, samples []int16, ssrc uint32) {
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to}
	seq, ts := uint16(1), uint32(0)
	next := time.Now()
	for off := 0; off+160 <= len(samples); off += 160 {
		pkt := media.BuildRTP(media.Packet{PayloadType: 0, Sequence: seq, Timestamp: ts, SSRC: ssrc, Payload: media.EncodeULaw(nil, samples[off:off+160])})
		_, _ = e.conn.WriteToUDP(pkt, dst)
		seq++
		ts += 160
		next = next.Add(20 * time.Millisecond)
		time.Sleep(time.Until(next))
	}
}

func (e *endpoint) received(within time.Duration) int {
	n := 0
	deadline := time.After(within)
	for {
		select {
		case <-e.got:
			n++
		case <-deadline:
			return n
		}
	}
}

func speech(ms int, seed int64) []int16 {
	rng := rand.New(rand.NewSource(seed))
	out := make([]int16, ms*8)
	for i := range out {
		env := 0.35 + 0.65*math.Abs(math.Sin(2*math.Pi*4*float64(i)/8000))
		out[i] = int16(rng.NormFloat64() * 4000 * env)
	}
	return out
}

func ringback(ms int) []int16 {
	out := make([]int16, ms*8)
	for i := range out {
		t := float64(i) / 8000
		out[i] = int16((math.Sin(2*math.Pi*440*t) + math.Sin(2*math.Pi*480*t)) / 2 * 6000)
	}
	return out
}

// sdpPort reads the audio port from an SDP body.
func sdpPort(t *testing.T, body []byte) int {
	s, err := media.ParseSDP(body)
	if err != nil {
		t.Fatalf("sdp: %v\n%s", err, body)
	}
	return s.Port
}

func waitFor(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (h *harness) mediaRow(callID string) store.MediaCall {
	m, _, _ := h.db.MediaCallByCallID(context.Background(), callID)
	return m
}

func answerWith(rtpPort int, ring bool) func(in *inbound) {
	return func(in *inbound) {
		if ring {
			_ = in.dlg.Respond(180, "Ringing", nil)
			time.Sleep(100 * time.Millisecond)
		}
		_ = in.dlg.RespondSDP(sdpFor(rtpPort))
	}
}

func TestBridgeCarriesTheCallAndHangsUpTheFarEndWhenTheCallerLeaves(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("leg A: %v (codes %v)", err, codes)
	}
	if len(codes) < 2 || codes[len(codes)-1] != 200 {
		t.Fatalf("leg A responses %v", codes)
	}
	in := <-h.sw.legBs
	if in.req.Recipient.User != "+14155550100" || in.req.From().Address.User != "+13125550188" {
		t.Fatalf("leg B identity: %s from %s", in.req.Recipient.String(), in.req.From().Address.String())
	}
	if in.req.GetHeader("X-Falcon-Leg") == nil || in.req.GetHeader("P-Asserted-Identity") == nil {
		t.Fatal("leg B lacks X-Falcon-Leg or P-Asserted-Identity")
	}
	if in.req.GetHeader("Supported") != nil || in.req.GetHeader("Session-Expires") != nil {
		t.Fatal("leg B carried Supported or Session-Expires")
	}
	bPort := sdpPort(t, in.req.Body())
	aPort := sdpPort(t, dlgA.InviteResponse.Body())
	if aPort == caller.port() || bPort == callee.port() || aPort < portBase || bPort < portBase {
		t.Fatalf("media not anchored on the bridge: a=%d b=%d", aPort, bPort)
	}
	if err := dlgA.Ack(ctx); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); caller.send(aPort, speech(1000, 1), 11) }()
	go func() { defer wg.Done(); callee.send(bPort, speech(1000, 2), 22) }()
	wg.Wait()
	if n := callee.received(300 * time.Millisecond); n < 40 {
		t.Fatalf("callee heard %d caller packets", n)
	}
	if n := caller.received(300 * time.Millisecond); n < 40 {
		t.Fatalf("caller heard %d callee packets", n)
	}

	// The caller hangs up. The far end must get a BYE at once.
	byeAt := time.Now()
	if err := dlgA.Bye(ctx); err != nil {
		t.Fatalf("caller bye: %v", err)
	}
	select {
	case bye := <-h.sw.byes:
		if callIDOf(bye) != callIDOf(in.req) {
			t.Fatalf("BYE on the wrong leg: %s", callIDOf(bye))
		}
		if d := time.Since(byeAt); d > time.Second {
			t.Fatalf("far end hung up after %s", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the far end was left up after the caller hung up")
	}

	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "row closed", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 && h.mediaRow(callID).Recording != "" })
	row := h.mediaRow(callID)
	if row.EndedBy != endCaller || row.Status != 200 || row.AnswerMS <= 0 || row.ConnectMS < row.AnswerMS || row.Carry != CarryChallenge || row.Codec != "PCMU/8000" || row.FAS != "" {
		t.Fatalf("row %+v", row)
	}
	path, ok := store.RecordingPath(h.dir, row.Recording)
	if !ok {
		t.Fatalf("recording path %q", row.Recording)
	}
	wav, err := os.ReadFile(path)
	if err != nil || len(wav) < 44 || wav[22] != 2 {
		t.Fatalf("recording is not stereo: %v", err)
	}
	if row.Seconds < 0.9 {
		t.Fatalf("recording is %.2f s", row.Seconds)
	}
	waitFor(t, "sink", 2*time.Second, func() bool { h.sink.mu.Lock(); defer h.sink.mu.Unlock(); return len(h.sink.recs) == 1 })
	ev, _, _ := h.db.EventByCallID(context.Background(), callID)
	if ev.Answered == nil || !*ev.Answered {
		t.Fatalf("outcome not stored on the event: %+v", ev)
	}
	if h.br.Active() != 0 {
		t.Fatalf("active calls %d after hangup", h.br.Active())
	}
}

func TestBridgeHangsUpTheCallerWhenTheFarEndLeaves(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	in := <-h.sw.legBs
	time.Sleep(200 * time.Millisecond)
	if err := in.dlg.Bye(ctx); err != nil {
		t.Fatalf("far end bye: %v", err)
	}
	select {
	case bye := <-h.sw.byes:
		if callIDOf(bye) != callIDOf(dlgA.InviteRequest) {
			t.Fatalf("BYE on the wrong leg")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the caller was left up after the far end hung up")
	}
	waitFor(t, "row closed", 5*time.Second, func() bool { return h.mediaRow(callIDOf(dlgA.InviteRequest)).EndedBy == endCallee })
}

// answered sets up a call whose caller has not sent its ACK.
func (h *harness) answered(ctx context.Context) (*sipgo.DialogClientSession, *call) {
	h.t.Helper()
	h.sw.onB = answerWith(30002, false)
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	if err != nil {
		h.t.Fatal(err)
	}
	return dlgA, h.ringing()
}

// sipgo can read the caller's BYE before its ACK. The caller ended the call
// then too, not Falcon.
func TestCallerByeBeforeItsAckIsACallerHangup(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dlgA, c := h.answered(ctx)
	// This holds ReadBye after it ended the wait for the ACK in connect.
	c.aTx.OnTerminate(func(string, error) { <-c.done })
	if _, err := dlgA.Do(ctx, sip.NewRequest(sip.BYE, dlgA.InviteResponse.Contact().Address)); err != nil {
		t.Fatalf("caller bye: %v", err)
	}
	h.wantBye(c.b.InviteRequest)
	waitFor(t, "row closed", 5*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if by := h.mediaRow(c.id).EndedBy; by != endCaller {
		t.Fatalf("ended by %s", by)
	}
}

// The far end gets one BYE for a caller that hung up, also when it refuses
// that BYE. The caller gets none, also when its ACK is read last.
func TestCallerByeBeforeItsAckSendsOneBye(t *testing.T) {
	for _, refuses := range []bool{false, true} {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		arrived, confirm := make(chan string, 8), make(chan struct{})
		h.sw.onBye = func(bye *sip.Request) {
			if refuses {
				h.sw.mu.Lock()
				delete(h.sw.dlgB, callIDOf(bye)) // The switch answers 481.
				h.sw.mu.Unlock()
			}
			arrived <- callIDOf(bye)
			<-confirm
		}
		dlgA, c := h.answered(ctx)
		if _, err := dlgA.Do(ctx, sip.NewRequest(sip.BYE, dlgA.InviteResponse.Contact().Address)); err != nil {
			t.Fatalf("caller bye: %v", err)
		}
		got := []string{<-arrived}
		c.ack(c.aReq, nil) // The ACK of a caller has the CSeq of its INVITE.
		time.Sleep(100 * time.Millisecond)
		close(confirm)
		time.Sleep(300 * time.Millisecond)
		for len(arrived) > 0 {
			got = append(got, <-arrived)
		}
		if !slices.Equal(got, []string{c.bID}) {
			t.Fatalf("refuses %v: BYEs on %v, want one on the far end %s (caller %s)", refuses, got, c.bID, c.id)
		}
	}
}

// With no ACK and no BYE of this dialog, Falcon ends the call.
func TestCallerThatNeverSendsItsAckIsHungUpByFalcon(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dlgA, c := h.answered(ctx)
	invite, ok := dlgA.InviteRequest, dlgA.InviteResponse
	if code := h.strayBye(ctx, invite.From().Params, ok.To().Params, c.id, 0); code != 481 {
		t.Fatalf("a BYE from before the INVITE got %d", code)
	}
	c.aTx.Terminate() // Falcon can not send its 200 again.
	h.wantBye(invite)
	waitFor(t, "row closed", 5*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if by := h.mediaRow(c.id).EndedBy; by != endFalcon {
		t.Fatalf("ended by %s", by)
	}
}

// byeWith builds a BYE to Falcon with these tags.
func (h *harness) byeWith(from, to sip.HeaderParams, callID string, cseq uint32) *sip.Request {
	uri := sip.Uri{Scheme: "sip", User: "falcon", Host: "127.0.0.1", Port: h.br.UDPAddr().(*net.UDPAddr).Port}
	bye, id := sip.NewRequest(sip.BYE, uri), sip.CallIDHeader(callID)
	bye.AppendHeader(&sip.FromHeader{Address: uri, Params: from.Clone()})
	bye.AppendHeader(&sip.ToHeader{Address: uri, Params: to.Clone()})
	bye.AppendHeader(&id)
	bye.AppendHeader(&sip.CSeqHeader{SeqNo: cseq, MethodName: sip.BYE})
	bye.SetTransport(strings.ToUpper(h.sw.proto))
	return bye
}

// strayBye sends a BYE with these tags and returns the answer of Falcon.
func (h *harness) strayBye(ctx context.Context, from, to sip.HeaderParams, callID string, cseq uint32) int {
	h.t.Helper()
	res, err := h.sw.cli.Do(ctx, h.byeWith(from, to, callID, cseq))
	if err != nil {
		h.t.Fatal(err)
	}
	return res.StatusCode
}

// A proxy can ring two phones, and the BYE of the one that lost has the
// Call-ID of the call that is up. Only the tags tell them apart.
func TestByeOfAnotherDialogDoesNotEndTheCall(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dlgA, c := h.answered(ctx)
	_ = dlgA.Ack(ctx)
	other := sip.NewParams()
	other.Add("tag", "other")
	caller, falconA := dlgA.InviteRequest.From().Params, dlgA.InviteResponse.To().Params
	farEnd, falconB := c.b.InviteResponse.To().Params, c.b.InviteRequest.From().Params
	for _, leg := range []struct {
		name, callID string
		from, to     sip.HeaderParams
	}{
		{"caller, wrong From tag", c.id, other, falconA},
		{"caller, wrong To tag", c.id, caller, other},
		{"caller, no To tag", c.id, caller, sip.NewParams()},
		{"far end, wrong From tag", c.bID, other, falconB},
		{"far end, wrong To tag", c.bID, farEnd, other},
	} {
		if code := h.strayBye(ctx, leg.from, leg.to, leg.callID, 1<<30); code != 481 || h.br.Active() != 1 {
			t.Fatalf("%s: got %d, %d calls up", leg.name, code, h.br.Active())
		}
	}
	if code := h.strayBye(ctx, farEnd, falconB, c.bID, 1<<30); code != 200 {
		t.Fatalf("the BYE of the far end got %d", code)
	}
	h.wantBye(dlgA.InviteRequest)
}

// The far end has no tag of its own before its answer, but its BYE must name
// the tag of Falcon.
func TestByeWhileTheFarEndRings(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	c := h.ringing()
	other := sip.HeaderParams{{K: "tag", V: "other"}}
	if code := h.strayBye(ctx, other, other, c.bID, 1<<30); code != 481 || h.br.Active() != 1 {
		t.Fatalf("a BYE of another dialog got %d, %d calls up", code, h.br.Active())
	}
	if code := h.strayBye(ctx, other, c.b.InviteRequest.From().Params, c.bID, 1<<30); code != 200 {
		t.Fatalf("the BYE of the far end got %d", code)
	}
	var dr *sipgo.ErrDialogResponse
	if err := <-result; !errors.As(err, &dr) || dr.Res.StatusCode != 480 {
		t.Fatalf("want 480, got %v", err)
	}
	waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if row := h.mediaRow(c.id); row.EndedBy != endCallee || row.Status != 480 {
		t.Fatalf("the far end hung up while it rang: row %+v", row)
	}
}

// respondTx passes the code of each response to respond.
type respondTx struct {
	sip.ServerTransaction
	respond func(code int) error
}

func (tx respondTx) Respond(res *sip.Response) error { return tx.respond(res.StatusCode) }

// ReadBye wakes run before bye goes on, so run can be the one that answers
// the caller. A BYE whose 200 does not go out ends nothing yet: the far end
// sends it again.
func TestRunAnswersForAFarEndThatHungUpWhileItRang(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	c := h.ringing()
	bye, id := sip.NewRequest(sip.BYE, c.b.InviteRequest.Recipient), sip.CallIDHeader(c.bID)
	bye.AppendHeader(&id)
	bye.AppendHeader(&sip.ToHeader{Params: c.b.InviteRequest.From().Params.Clone()})
	var codes []int
	c.bye(bye, respondTx{respond: func(code int) error { codes = append(codes, code); return sip.ErrTransactionTransport }})
	if !slices.Equal(codes, []int{200, 481}) {
		t.Fatalf("a BYE whose 200 does not go out got %v", codes)
	}
	select {
	case err := <-result:
		t.Fatalf("a refused BYE ended the caller: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	// The first half of bye. Nothing but run can answer the caller now.
	c.calleeBye.Store(true)
	if err := c.b.ReadBye(bye, respondTx{respond: func(int) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	var dr *sipgo.ErrDialogResponse
	if err := <-result; !errors.As(err, &dr) || dr.Res.StatusCode != 480 {
		t.Fatalf("want 480, got %v", err)
	}
	waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if row := h.mediaRow(c.id); row.EndedBy != endCallee || row.Status != 480 {
		t.Fatalf("row %+v", row)
	}
}

// When run returns, sipgo ends the transaction of the caller. So run must not
// pass finalA while bye still writes the answer in it.
func TestFinalAnswerIsWrittenBeforeASecondOneReturns(t *testing.T) {
	writing, written := make(chan struct{}), make(chan struct{})
	c := &call{aReq: sip.NewRequest(sip.INVITE, sip.Uri{}), aTx: respondTx{respond: func(int) error {
		close(writing)
		<-written
		return nil
	}}}
	go c.finalA(480, nil)
	<-writing
	second := make(chan struct{})
	go func() { c.finalA(503, nil); close(second) }()
	select {
	case <-second:
		t.Fatal("returned before the answer was written")
	case <-time.After(100 * time.Millisecond):
	}
	close(written)
	<-second
	if c.status != 480 {
		t.Fatalf("status %d", c.status)
	}
}

// A peer can write the tags of its BYE in another way than those of its
// INVITE or its answer. That BYE must end the call.
func TestByeWithItsTagsWrittenAnotherWay(t *testing.T) {
	for _, params := range []string{";tag=x", "; tag=x", ";TAG=x", ";tag = x", ";tag=x ;a=b", ";a=b; Tag=x"} {
		m, err := sip.ParseMessage([]byte("BYE sip:falcon@127.0.0.1 SIP/2.0\r\nFrom: <sip:a@127.0.0.1>" + params +
			"\r\nTo: <sip:b@127.0.0.1>" + strings.ReplaceAll(params, "x", "y") + "\r\nContent-Length: 0\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if from, to := tagsOf(m); from != "x" || to != "y" {
			t.Errorf("%q: read as %q and %q", params, from, to)
		}
	}
	for _, leg := range []string{"caller", "far end"} {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		dlgA, c := h.answered(ctx)
		_ = dlgA.Ack(ctx)
		id, other := c.id, c.b.InviteRequest
		theirs, ours := tagsOf(dlgA.InviteResponse)
		if leg == "far end" {
			id, other = c.bID, dlgA.InviteRequest
			ours, theirs = tagsOf(c.b.InviteResponse)
		}
		if code := h.strayBye(ctx, sip.HeaderParams{{K: " TAG ", V: theirs}}, sip.HeaderParams{{K: " TAG ", V: ours}}, id, 1<<30); code != 200 {
			t.Fatalf("the BYE of the %s got %d", leg, code)
		}
		h.wantBye(other)
	}
}

// A proxy can ring two phones, and both can answer. Falcon takes the first
// one. The second one must not stay up, and the first one must.
func TestSecondPhoneThatAnswersIsHungUp(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) { secondPhoneIsHungUp(t, network) })
	}
}

func secondPhoneIsHungUp(t *testing.T, network string) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, network: network})
	atSecond := make(chan sip.RequestMethod, 8)
	note := func(req *sip.Request) {
		if _, tag := tagsOf(req); tag == "second" {
			atSecond <- req.Method
		}
	}
	h.sw.onAck, h.sw.onBye = note, note
	h.sw.onB = func(in *inbound) {
		_ = in.dlg.RespondSDP(sdpFor(30002))     // Returns once Falcon has sent its ACK.
		_ = in.tx.Respond(in.dlg.InviteResponse) // The first phone repeats its answer, as after a lost ACK.
		ok := sip.NewResponseFromRequest(in.req, 200, "OK", sdpFor(30004))
		ok.To().Params.Add("tag", "second")
		ok.AppendHeader(&h.sw.dua.ContactHDR)
		_ = in.tx.Respond(ok)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if network == "tcp" {
		// Another switch connects last. The ACK and the BYE are not for it.
		h.sw.connect(ctx, h.bridgeAddr())
		other := newFakeSwitch(t, "tcp")
		t.Cleanup(other.close)
		other.connect(ctx, h.bridgeAddr())
	}
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	got := map[sip.RequestMethod]int{}
	for range 2 {
		select {
		case method := <-atSecond:
			got[method]++
		case <-time.After(3 * time.Second):
			t.Fatalf("the second phone got %v, want an ACK and a BYE", got)
		}
	}
	if got[sip.ACK] != 1 || got[sip.BYE] != 1 {
		t.Fatalf("the second phone got %v, want an ACK and a BYE", got)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(h.sw.byes); n != 1 || h.br.Active() != 1 {
		t.Fatalf("%d BYEs and %d calls up, want the first phone to stay up", n, h.br.Active())
	}
}

// A BYE can come before Falcon's ACK is out. The far end that sent it gets the
// ACK and no BYE. Any other far end is still up, and must get one.
func TestByeBeforeFalconsAck(t *testing.T) {
	for name, tc := range map[string]struct {
		other, refused bool
		wantBye        bool
	}{
		"of the far end":        {},
		"of another phone":      {other: true, wantBye: true},
		"refused, not answered": {refused: true, wantBye: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
			answer, acked := make(chan struct{}), make(chan struct{})
			h.sw.onB = func(in *inbound) {
				<-answer
				_ = in.dlg.RespondSDP(sdpFor(30002))
				close(acked)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000) }()
			c := h.ringing()
			code := make(chan int, 1)
			c.b.OnState(func(s sip.DialogState) {
				if s != sip.DialogStateEstablished {
					return
				}
				// Falcon has the answer, and waits here before its ACK.
				from, falcon := c.b.InviteResponse.To().Params, c.b.InviteRequest.From().Params
				if tc.other {
					from = sip.HeaderParams{{K: "tag", V: "other"}}
				}
				if !tc.refused {
					code <- h.strayBye(ctx, from, falcon, c.bID, 1<<30)
					<-c.done
					return
				}
				bye, id := sip.NewRequest(sip.BYE, c.b.InviteRequest.Recipient), sip.CallIDHeader(c.bID)
				bye.AppendHeader(&id)
				bye.AppendHeader(&sip.FromHeader{Params: from.Clone()})
				bye.AppendHeader(&sip.ToHeader{Params: falcon.Clone()})
				last := 0
				c.bye(bye, respondTx{respond: func(code int) error { last = code; return sip.ErrTransactionTransport }})
				code <- last
			})
			close(answer)
			want := 200
			if tc.refused {
				want = 481
			}
			if got := <-code; got != want {
				t.Fatalf("the BYE got %d, want %d", got, want)
			}
			select {
			case <-acked:
			case <-time.After(3 * time.Second):
				t.Fatal("the far end got no ACK")
			}
			if tc.refused { // The call is up.
				waitFor(t, "the caller's answer", 3*time.Second, func() bool {
					c.mu.Lock()
					defer c.mu.Unlock()
					return c.connected
				})
				h.cancel()
			}
			got, wait := false, 300*time.Millisecond
			if tc.wantBye {
				wait = 3 * time.Second
			}
			select {
			case bye := <-h.sw.byes:
				got = callIDOf(bye) == c.bID
			case <-time.After(wait):
			}
			if got != tc.wantBye {
				t.Fatalf("the far end got a BYE: %v, want %v", got, tc.wantBye)
			}
		})
	}
}

// A far end may hang up right after its answer, while Falcon still answers
// the caller. Falcon must keep running and end both legs, also when the far
// end rang first.
func TestFarEndHangsUpRightAfterItsAnswer(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	var calls atomic.Int32
	farEnd := make(chan error, 1)
	h.sw.onB = func(in *inbound) {
		if calls.Add(1)%2 == 0 {
			_ = in.dlg.Respond(180, "Ringing", nil)
		}
		// Returns once Falcon has sent its ACK.
		_ = in.dlg.RespondSDP(sdpFor(30002))
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		farEnd <- in.dlg.Bye(ctx)
	}
	for i := range 30 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		var dr *sipgo.ErrDialogResponse
		if err == nil {
			_ = dlgA.Ack(ctx)
			h.wantBye(dlgA.InviteRequest)
		} else if !errors.As(err, &dr) {
			t.Fatalf("call %d: the caller got no final answer: %v (codes %v)", i, err, codes)
		}
		if err := <-farEnd; err != nil {
			t.Fatalf("call %d: far end bye: %v", i, err)
		}
		callID := callIDOf((<-h.sw.legBs).req)
		waitFor(t, "call forgotten", 3*time.Second, func() bool { return h.br.lookup(callID) == nil })
		cancel()
	}
	waitFor(t, "no live row", 3*time.Second, func() bool {
		rows, err := h.db.LiveCalls(context.Background())
		return err == nil && len(rows) == 0
	})
	if h.br.Active() != 0 {
		t.Fatalf("active calls %d", h.br.Active())
	}
}

// connect marks the caller answered before the 200 is in its dialog. A
// hangup in between must wait for the 200, and then send the BYE.
func TestHangupWaitsForTheAnswerToTheCaller(t *testing.T) {
	for _, ring := range []bool{false, true} {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
		h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		answered := make(chan *sipgo.DialogClientSession, 1)
		go func() {
			dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
			if err != nil {
				t.Errorf("leg A: %v", err)
			}
			answered <- dlgA
		}()
		c := h.ringing()
		c.mu.Lock()
		c.finalSent, c.connected = true, true
		c.mu.Unlock()
		if ring {
			_ = c.a.Respond(180, "Ringing", nil)
		}
		hungUp := make(chan struct{})
		go func() { c.hangupA(); close(hungUp) }()
		select {
		case <-hungUp:
			t.Fatalf("ring %v: gave up before the 200 was sent", ring)
		case <-time.After(100 * time.Millisecond):
		}
		go func() { _ = c.a.Respond(200, "OK", sdpFor(30002)) }()
		dlgA := <-answered
		_ = dlgA.Ack(ctx)
		h.wantBye(dlgA.InviteRequest)
	}
}

// A stop can fail the caller while the far end's answer is on its way. No
// BYE can go out before Falcon's ACK, so it must follow the ACK.
func TestFarEndThatAnswersAStoppedCallIsHungUp(t *testing.T) {
	for _, fasMode := range []string{"monitor", "enforce"} {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true, fasMode: fasMode})
		failed, acked := make(chan struct{}), make(chan struct{})
		h.sw.onB = func(in *inbound) {
			<-failed
			_ = in.dlg.RespondSDP(sdpFor(30002))
			close(acked)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000) }()
		c := h.ringing()
		c.finalA(503, nil)
		close(failed)
		<-acked
		c.teardown(endShutdown)
		h.wantBye(c.b.InviteRequest)
	}
}

// rawFarEnd is a far end that answers the INVITE with each code it gets from
// codes, such as 180. onCancel answers the INVITE and the CANCEL when
// Falcon's CANCEL arrives. rawFarEnd returns the requests that arrive.
func (h *harness) rawFarEnd(codes <-chan int, onCancel func(invite, cancel func(code int))) <-chan *sip.Request {
	h.t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close() })
	h.route(conn.LocalAddr().String())
	got := make(chan *sip.Request, 16)
	go func() {
		var invite *sip.Request
		seen := map[sip.RequestMethod]bool{}
		for {
			buf := make([]byte, 4096)
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			m, _ := sip.ParseMessage(buf[:n])
			req, ok := m.(*sip.Request)
			if !ok || seen[req.Method] {
				continue // A busy machine can make Falcon repeat a request.
			}
			seen[req.Method] = true
			if from.String() != h.bridgeAddr() {
				h.t.Errorf("%s came from %s, not from Falcon's SIP port", req.Method, from)
			}
			got <- req
			answer := func(req *sip.Request, code int) {
				var body []byte
				if req.Method == sip.INVITE && code == 200 {
					body = sdpFor(30002)
				}
				_, _ = conn.WriteToUDP([]byte(sip.NewResponseFromRequest(req, code, "Answer", body).String()), from)
			}
			switch req.Method {
			case sip.INVITE:
				invite = req
				invite.To().Params.Add("tag", "far")
				go func() {
					for code := range codes {
						answer(req, code)
					}
				}()
			case sip.CANCEL:
				onCancel(func(code int) { answer(invite, code) }, func(code int) { answer(req, code) })
			case sip.BYE:
				answer(req, 200)
			}
		}
	}()
	return got
}

// A far end can answer while Falcon's CANCEL is on its way. It gets an ACK
// and a BYE, whoever gave the call up and whatever it says to the CANCEL.
func TestFarEndWhoseAnswerCrossesTheCancelIsHungUp(t *testing.T) {
	for name, giveUp := range map[string]func(h *harness, c *call, hangUp func()){
		"caller cancels": func(_ *harness, _ *call, hangUp func()) { hangUp() },
		"Falcon stops":   func(h *harness, _ *call, _ func()) { h.cancel() },
		"loop":           func(_ *harness, c *call, _ func()) { c.abortLoop() },
	} {
		for says, onCancel := range map[string]func(invite, cancel func(code int)){
			"200":                   func(invite, cancel func(code int)) { invite(200); cancel(200) },
			"481":                   func(invite, cancel func(code int)) { invite(200); cancel(481) },
			"481 before its answer": func(invite, cancel func(code int)) { cancel(481); time.Sleep(50 * time.Millisecond); invite(200) },
			// sipgo's WaitAnswer returns after 11 responses.
			"200 after ten more 180": func(invite, cancel func(code int)) {
				for range 10 {
					invite(180)
					time.Sleep(2 * time.Millisecond)
				}
				invite(200)
				cancel(200)
			},
		} {
			t.Run(name+", "+says, func(t *testing.T) {
				h := newHarness(t, options{action: score.ActionAllow})
				first := make(chan int, 1)
				first <- 180
				atFarEnd := h.rawFarEnd(first, onCancel)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				rings := make(chan struct{}, 1)
				go func() {
					dlgA, err := h.sw.invite(ctx, h.bridgeAddr(), 30000)
					if err == nil {
						_ = h.sw.waitAnswer(ctx, dlgA, func(code int) {
							if code == 180 {
								rings <- struct{}{}
							}
						})
					}
				}()
				invite := wantRequest(t, atFarEnd, sip.INVITE)
				<-rings
				c := h.br.lookup(callIDOf(invite))
				giveUp(h, c, cancel)
				wantRequest(t, atFarEnd, sip.CANCEL)
				wantRequest(t, atFarEnd, sip.ACK)
				wantRequest(t, atFarEnd, sip.BYE)
				waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
				if rows, err := h.db.LiveCalls(context.Background()); err != nil || len(rows) != 0 {
					t.Errorf("%d calls still saved as live, %v", len(rows), err)
				}
			})
		}
	}
}

// A proxy passes on the 180 of each phone that it rings (RFC 3261 16.7). With
// its own 100 that is more than the 11 responses that sipgo's WaitAnswer takes.
// The call must go on as with one phone, also when it is given up after that.
func TestRingGroup(t *testing.T) {
	for name, tc := range map[string]struct {
		giveUp func(c *call, hangUp func()) // nil: the first phone answers
		want   int                          // the final answer the caller gets, 0 when it cancelled
	}{
		"answered":       {want: 200},
		"caller cancels": {giveUp: func(_ *call, hangUp func()) { hangUp() }},
		"ring limit":     {giveUp: func(c *call, _ func()) { c.stopRing() }, want: 503},
	} {
		for _, phones := range []int{10, 25} {
			t.Run(fmt.Sprintf("%s, %d phones", name, phones), func(t *testing.T) {
				h := newHarness(t, options{action: score.ActionAllow})
				codes := make(chan int, phones+2)
				defer close(codes)
				codes <- 100
				for range phones {
					codes <- 180
				}
				// A phone answers while Falcon's CANCEL is on its way.
				atFarEnd := h.rawFarEnd(codes, func(invite, cancel func(code int)) { invite(200); cancel(200) })
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				heard, left := make(chan int, phones+1), make(chan struct{})
				go func() {
					defer close(left)
					dlgA, err := h.sw.invite(ctx, h.bridgeAddr(), 30000)
					if err == nil {
						err = h.sw.waitAnswer(ctx, dlgA, func(code int) {
							if code != 100 {
								heard <- code
							}
						})
					}
					if err == nil {
						_ = dlgA.Ack(ctx)
						_ = dlgA.Bye(ctx)
					}
				}()
				hear := func(want int) {
					t.Helper()
					select {
					case code := <-heard:
						if code != want {
							t.Fatalf("the caller got %d, want %d", code, want)
						}
					case <-time.After(3 * time.Second):
						t.Fatalf("the caller got no %d", want)
					}
				}
				invite := wantRequest(t, atFarEnd, sip.INVITE)
				for range phones {
					hear(180)
				}
				c := h.br.lookup(callIDOf(invite))
				if tc.giveUp == nil {
					codes <- 200
				} else {
					tc.giveUp(c, cancel)
					wantRequest(t, atFarEnd, sip.CANCEL)
				}
				if tc.want != 0 {
					hear(tc.want)
				}
				wantRequest(t, atFarEnd, sip.ACK)
				wantRequest(t, atFarEnd, sip.BYE)
				<-left
				waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
			})
		}
	}
}

// The caller of a loop gets its answer first. A far end that answered and is
// silent after that takes 5 seconds to hang up.
func TestCallerOfALoopDoesNotWaitForASilentFarEnd(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	first, silent := make(chan int, 1), make(chan struct{})
	first <- 180
	atFarEnd := h.rawFarEnd(first, func(invite, cancel func(code int)) { invite(200); cancel(200); <-silent })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	invite := wantRequest(t, atFarEnd, sip.INVITE)
	var c *call
	waitFor(t, "leg B", 3*time.Second, func() bool { c = h.br.lookup(callIDOf(invite)); return c != nil })
	c.abortLoop()
	select {
	case err := <-result:
		var dr *sipgo.ErrDialogResponse
		if !errors.As(err, &dr) || dr.Res.StatusCode != 482 {
			t.Errorf("want 482, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("the caller waits for the far end")
	}
	close(silent)
	wantRequest(t, atFarEnd, sip.CANCEL)
	wantRequest(t, atFarEnd, sip.ACK)
	wantRequest(t, atFarEnd, sip.BYE)
}

// A caller can cancel before the far end rings. No CANCEL can go out until
// it rings. A far end that then answers 487 gets the ACK for that, no BYE.
func TestCancelWaitsUntilTheFarEndRings(t *testing.T) {
	for _, code := range []int{200, 481} {
		h := newHarness(t, options{action: score.ActionAllow})
		first := make(chan int)
		atFarEnd := h.rawFarEnd(first, func(invite, cancel func(code int)) { cancel(code); invite(487) })
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan *sipgo.DialogClientSession, 1)
		go func() {
			dlgA, _, _ := h.sw.call(ctx, h.bridgeAddr(), 30000)
			result <- dlgA
		}()
		invite := wantRequest(t, atFarEnd, sip.INVITE)
		cancel()
		var dlgA *sipgo.DialogClientSession
		select {
		case dlgA = <-result:
		case <-time.After(3 * time.Second):
			t.Fatal("the caller waits for the far end")
		}
		wantNoRequest(t, atFarEnd)
		first <- 180
		wantRequest(t, atFarEnd, sip.CANCEL)
		if ack := wantRequest(t, atFarEnd, sip.ACK); branchOf(ack) != branchOf(invite) {
			t.Fatal("a far end that never answered got an ACK for an answer")
		}
		var row store.MediaCall
		waitFor(t, "row closed", 3*time.Second, func() bool { row = h.mediaRow(callIDOf(dlgA.InviteRequest)); return row.EndMS > 0 })
		if row.EndedBy != endCaller || row.Status != 487 || row.RingMS != 0 || row.AnswerMS != 0 {
			t.Fatalf("the caller left before the far end rang: row %+v", row)
		}
		wantNoRequest(t, atFarEnd)
	}
}

// A far end can answer without ringing after the caller left. It is too late
// for a CANCEL then. It gets the ACK and the BYE at once.
func TestFarEndThatAnswersALeftCallWithoutRingingIsHungUp(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	first := make(chan int)
	atFarEnd := h.rawFarEnd(first, func(_, _ func(code int)) {})
	ctx, cancel := context.WithCancel(context.Background())
	left := make(chan struct{})
	go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000); close(left) }()
	wantRequest(t, atFarEnd, sip.INVITE)
	cancel()
	<-left
	first <- 200
	wantRequest(t, atFarEnd, sip.ACK)
	wantRequest(t, atFarEnd, sip.BYE)
	wantNoRequest(t, atFarEnd)
}

func branchOf(req *sip.Request) string {
	branch, _ := req.Via().Params.Get("branch")
	return branch
}

// wantRequest returns the next request that arrives at a far end.
func wantRequest(t *testing.T, arrived <-chan *sip.Request, method sip.RequestMethod) *sip.Request {
	t.Helper()
	select {
	case req := <-arrived:
		if req.Method != method {
			t.Fatalf("the far end got %s, want %s", req.Method, method)
		}
		return req
	case <-time.After(3 * time.Second):
		t.Fatalf("the far end got no %s", method)
	}
	return nil
}

func wantNoRequest(t *testing.T, arrived <-chan *sip.Request) {
	t.Helper()
	select {
	case req := <-arrived:
		t.Fatalf("the far end got %s, want nothing", req.Method)
	case <-time.After(100 * time.Millisecond):
	}
}

// A caller can cancel after the far end answered and before Falcon's 200.
// That is a cancelled call, and the caller gets no BYE for it.
func TestCallerCancelsJustBeforeItsAnswer(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	answer := make(chan struct{})
	h.sw.onB = func(in *inbound) {
		<-answer
		_ = in.dlg.RespondSDP(sdpFor(30002))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan *sipgo.DialogClientSession, 1)
	go func() {
		dlgA, _, _ := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- dlgA
	}()
	c := h.ringing()
	c.mu.Lock() // Falcon can not act on the CANCEL, and not go on with the 200.
	cancel()
	<-result
	close(answer)
	waitFor(t, "the answer", 3*time.Second, func() bool { return c.b.LoadState() == sip.DialogStateEstablished })
	time.Sleep(20 * time.Millisecond)
	c.mu.Unlock()
	h.wantBye(c.b.InviteRequest)
	waitFor(t, "row closed", 2*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if row := h.mediaRow(c.id); row.EndedBy != endCaller || row.Status != 487 || row.ConnectMS != 0 {
		t.Fatalf("row %+v", row)
	}
	select {
	case bye := <-h.sw.byes:
		t.Fatalf("one more BYE, on %s", callIDOf(bye))
	case <-time.After(200 * time.Millisecond):
	}
}

// The far end or Falcon can end a call in the moment Falcon answers the
// caller. Wherever connect comes in, no leg stays up.
func TestCallThatEndsWhileTheCallerIsAnswered(t *testing.T) {
	for _, by := range []string{endCallee, endLimit} {
		for turns := range 5 {
			acked, goOn := make(chan struct{}), make(chan struct{})
			h := newHarness(t, options{action: score.ActionAllow, carryAll: true, beforeConnect: func() { close(acked); <-goOn }})
			farEnd := make(chan *inbound, 1)
			h.sw.onB = func(in *inbound) {
				_ = in.dlg.RespondSDP(sdpFor(30002))
				farEnd <- in
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			result := make(chan error, 1)
			var dlgA *sipgo.DialogClientSession
			go func() {
				var err error
				dlgA, _, err = h.sw.call(ctx, h.bridgeAddr(), 30000)
				result <- err
			}()
			c := h.ringing()
			<-acked
			in := <-farEnd
			end := func() { c.hangup(endLimit) }
			if by == endCallee {
				end = func() { _ = in.dlg.Bye(ctx) }
			}
			takeTurns(&c.mu, turns, end, func() { close(goOn) })
			var dr *sipgo.ErrDialogResponse
			if err := <-result; err == nil {
				_ = dlgA.Ack(ctx)
				h.wantBye(dlgA.InviteRequest)
			} else if !errors.As(err, &dr) {
				t.Fatalf("ended by %s, connect after %d turns: the caller got no answer: %v", by, turns, err)
			}
			waitFor(t, "far end down", 3*time.Second, func() bool { return in.dlg.LoadState() == sip.DialogStateEnded })
			waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
			cancel()
		}
	}
}

// The caller can hang up between the answer of the far end and Falcon's ACK.
// No BYE can go out then, so a later one must.
func TestCallerByeBeforeFalconsAckHangsUpTheFarEnd(t *testing.T) {
	for turns := range 4 {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
		answer := make(chan struct{})
		h.sw.onB = func(in *inbound) {
			<-answer
			_ = in.dlg.RespondSDP(sdpFor(30002))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000) }()
		c := h.ringing()
		code := make(chan int, 1)
		takeTurns(&c.mu, turns, func() { close(answer) }, func() {
			code <- h.strayBye(ctx, c.aReq.From().Params, c.a.InviteRequest.To().Params, c.id, 1<<30)
		})
		if got := <-code; got != 200 {
			t.Fatalf("the caller's BYE got %d", got)
		}
		h.wantBye(c.b.InviteRequest)
	}
}

// takeTurns runs first until it had the lock turns+1 times, and lets second
// have it next. A mutex is handed over in order once a waiter that waited
// 1 ms woke up and did not get it.
func takeTurns(mu *sync.Mutex, turns int, first, second func()) {
	const parked = 5 * time.Millisecond
	mu.Lock()
	go first()
	time.Sleep(parked)
	queue := func(next func()) {
		go next()
		time.Sleep(parked)
		mu.Unlock()
		if mu.TryLock() {
			time.Sleep(parked)
			mu.Unlock()
		}
	}
	for range turns {
		mine := make(chan struct{})
		queue(func() { mu.Lock(); close(mine) })
		<-mine
		time.Sleep(parked)
	}
	queue(second)
}

// A stop hangs up all calls at once. One far end that does not answer its
// BYE takes 5 seconds, and must not keep the others up.
func TestStopHangsUpAllCallsAtOnce(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	arrived, confirm := make(chan string, 8), make(chan struct{})
	h.sw.onBye = func(bye *sip.Request) { arrived <- callIDOf(bye); <-confirm }
	want := map[string]bool{}
	for range 3 {
		dlgA, c := h.answered(ctx)
		_ = dlgA.Ack(ctx)
		want[c.bID] = true
	}
	h.cancel()
	timeout := time.After(3 * time.Second)
	for len(want) > 0 {
		select {
		case id := <-arrived:
			delete(want, id)
		case <-timeout:
			t.Fatalf("%d far ends got no BYE while another one is slow", len(want))
		}
	}
	close(confirm)
}

// The BYE of the far end can cross the one it gets at a stop. The call is over
// once the caller has its BYE, and the stop must still wait for the far end.
func TestStopWaitsForEachBye(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	arrived, answer := make(chan string, 2), make(chan struct{})
	var byes atomic.Int32
	h.sw.onBye = func(bye *sip.Request) {
		first := byes.Add(1) == 1 // Counted before the test lets the next BYE out.
		arrived <- callIDOf(bye)
		if first {
			<-answer
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, c := h.answered(ctx)
	_ = dlgA.Ack(ctx)
	waitFor(t, "the caller's ACK", 3*time.Second, func() bool { return c.a.LoadState() == sip.DialogStateConfirmed })
	h.sw.mu.Lock()
	farEnd := h.sw.dlgB[c.bID]
	h.sw.mu.Unlock()
	h.cancel()
	if id := <-arrived; id != c.bID {
		t.Fatalf("the first BYE of the stop is on %s", id)
	}
	go func() { _ = farEnd.Bye(ctx) }()
	waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	select {
	case <-h.done:
		t.Fatal("the stop did not wait for the BYE of the far end")
	case <-time.After(200 * time.Millisecond):
	}
	close(answer)
}

// A far end can hang up at the moment of a stop. The caller gets one BYE for
// both, also when it refuses that BYE, and the stop waits for its answer.
func TestCallerGetsOneBye(t *testing.T) {
	for _, refuses := range []bool{false, true} {
		h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
		arrived, answer := make(chan string, 8), make(chan struct{})
		h.sw.onBye = func(bye *sip.Request) {
			if refuses {
				h.sw.mu.Lock()
				delete(h.sw.dlgA, callIDOf(bye)) // The switch answers 481.
				h.sw.mu.Unlock()
			}
			arrived <- callIDOf(bye)
			<-answer
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dlgA, c := h.answered(ctx)
		_ = dlgA.Ack(ctx)
		waitFor(t, "the caller's ACK", 3*time.Second, func() bool { return c.a.LoadState() == sip.DialogStateConfirmed })
		if code := h.strayBye(ctx, c.b.InviteResponse.To().Params, c.b.InviteRequest.From().Params, c.bID, 1<<30); code != 200 {
			t.Fatalf("the BYE of the far end got %d", code)
		}
		got := []string{<-arrived}
		h.cancel()
		select {
		case <-h.done:
			t.Fatal("the stop did not wait for the answer of the caller")
		case <-time.After(200 * time.Millisecond):
		}
		close(answer)
		<-h.done
		for len(arrived) > 0 {
			got = append(got, <-arrived)
		}
		if !slices.Equal(got, []string{c.id}) {
			t.Fatalf("refuses %v: BYEs on %v, want one on the caller %s", refuses, got, c.id)
		}
	}
}

// No BYE goes out before the ACK of the caller. A hangup that waits for it in
// vain leaves the BYE to a later one.
func TestCallerWithoutAnAckGetsItsByeFromALaterHangup(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, c := h.answered(ctx)
	c.hangupA() // Gives up after 5 seconds.
	if n := len(h.sw.byes); n != 0 {
		t.Fatalf("%d BYEs before the ACK", n)
	}
	c.hangupA()
	h.wantBye(dlgA.InviteRequest)
}

// beforeListed runs do between the count of a call and its place in the list
// of calls. There is no folder for recordings, so Falcon logs a line then.
func (h *harness) beforeListed(do func()) {
	h.t.Helper()
	if err := os.WriteFile(h.dir, nil, 0o600); err != nil {
		h.t.Fatal(err)
	}
	prev := log.Writer()
	log.SetOutput(onLine{"recording off", do})
	h.t.Cleanup(func() { log.SetOutput(prev) })
}

// onLine is a process log that runs do when it gets a line.
type onLine struct {
	line string
	do   func()
}

func (l onLine) Write(p []byte) (int, error) {
	if strings.Contains(string(p), l.line) {
		l.do()
	}
	return len(p), nil
}

// A stop can come between the count of a call and its place in the list of
// calls. The call must end all the same, or the stop waits for it.
func TestStopEndsACallThatIsNotListedYet(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
	h.beforeListed(func() {
		h.cancel()
		for h.br.track(&h.br.setups) { // until the stop has read the list
			h.br.setups.Done()
			time.Sleep(time.Millisecond)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 503 {
		t.Fatalf("want 503, got %v", err)
	}
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stop waits for the call")
	}
}

// A stop can also come right after the call got its place in that list. The far
// end rings a moment later, and must get its CANCEL.
func TestStopCancelsACallThatWasJustListed(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	cancelled := make(chan struct{})
	h.sw.onB = func(in *inbound) {
		_ = in.dlg.Respond(180, "Ringing", nil)
		<-in.dlg.Context().Done()
		close(cancelled)
	}
	h.beforeListed(func() {
		locked := make(chan struct{})
		go takeTurns(&h.br.mu, 0, func() { close(locked) }, h.cancel)
		<-locked
	})
	// On one processor the stop goes on when it gets the lock, and the call
	// that gave the lock away waits.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000) }()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		if len(h.sw.legBs) == 0 {
			t.Skip("the stop came before the call was listed, as in the test above") // On a busy machine.
		}
		t.Fatal("the far end rings on after the stop")
	}
}

// ringing waits for leg B at the far end and returns its call.
func (h *harness) ringing() (c *call) {
	h.t.Helper()
	select {
	case in := <-h.sw.legBs:
		waitFor(h.t, "leg B", 3*time.Second, func() bool { c = h.br.lookup(callIDOf(in.req)); return c != nil })
	case <-time.After(5 * time.Second):
		h.t.Fatal("the far end got no call")
	}
	return c
}

// wantBye waits for the BYE on the leg of this INVITE.
func (h *harness) wantBye(invite *sip.Request) {
	h.t.Helper()
	// A caller that sends no ACK gets it after up to 4.5 seconds, when sipgo
	// repeats its 200 for the second time.
	timeout := time.After(6 * time.Second)
	for {
		select {
		case bye := <-h.sw.byes:
			if callIDOf(bye) == callIDOf(invite) {
				return
			}
		case <-timeout:
			h.t.Fatal("the leg was left up")
		}
	}
}

func TestBridgeCancelsTheFarEndWhenTheCallerCancels(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	caller := newEndpoint(t)
	canceled := make(chan struct{})
	h.sw.onB = func(in *inbound) {
		_ = in.dlg.Respond(180, "Ringing", nil)
		<-in.dlg.Context().Done()
		close(canceled)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-h.sw.legBs
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	_, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err == nil {
		t.Fatalf("leg A answered: %v", codes)
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the far end kept ringing after the caller cancelled")
	}
	waitFor(t, "active zero", 5*time.Second, func() bool { return h.br.Active() == 0 })
	if len(h.sw.byes) != 0 {
		t.Fatal("a far end that never answered got a BYE")
	}
}

func TestBridgePassesCleanCallsBeforeAnswer(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 503 {
		t.Fatalf("want 503, got %v", err)
	}
	if dr.Res.GetHeader("X-Falcon-Action") == nil {
		t.Fatal("503 lacks the X-Falcon headers")
	}
	select {
	case <-h.sw.legBs:
		t.Fatal("a clean call was bridged")
	case <-time.After(200 * time.Millisecond):
	}
}

// sipgo puts a name without quotes in quotes. A backslash at its end must not
// move the start of the address into a parameter.
func TestBridgeScreensTheAddressOfTheCaller(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	conn, err := net.DialUDP("udp", nil, h.br.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for i, params := range []string{"", `;p="<sip:+14155550100@x>"`, `;"<sip:+14155550100@x>`} {
		id := "name-" + strconv.Itoa(i)
		_, _ = conn.Write([]byte("INVITE sip:+14155550100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP " + conn.LocalAddr().String() + ";branch=z9hG4bK" + id +
			"\r\nFrom: Bob\\ <sip:+442079460018@x>" + params + ";tag=1\r\nTo: <sip:+14155550100@x>\r\nCall-ID: " + id + "\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"))
		var raw string
		waitFor(t, "the screen of "+id, 5*time.Second, func() bool {
			h.screen.mu.Lock()
			defer h.screen.mu.Unlock()
			raw = h.screen.last.RawSIP
			return strings.Contains(raw, id)
		})
		m, err := sipmsg.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if from := sipmsg.SnapshotFrom(m, "127.0.0.1").FromUser; from != "+442079460018" && (params == "" || from != "") {
			t.Errorf("From is %s, caller %q", m.Get("From"), from)
		}
	}
}

func TestBridgeRejectsHardBlocksInEnforceMode(t *testing.T) {
	h := newHarness(t, options{action: score.ActionReject})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 603 {
		t.Fatalf("want 603, got %v", err)
	}
}

func TestBridgeRecordsWouldBeRejectsInMonitorMode(t *testing.T) {
	h := newHarness(t, options{action: score.ActionReject, held: "reject", mode: "monitor"})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("monitor mode must bridge a would-be reject: %v", err)
	}
	_ = dlgA.Ack(ctx)
	<-h.sw.legBs
	_ = dlgA.Bye(ctx)
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callIDOf(dlgA.InviteRequest)).Carry == CarryReject })
}

func TestBridgePassesTheFarEndFailureBack(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	h.sw.onB = func(in *inbound) { _ = in.dlg.Respond(486, "Busy Here", nil) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 486 {
		t.Fatalf("want 486, got %v", err)
	}
	waitFor(t, "active zero", 5*time.Second, func() bool { return h.br.Active() == 0 })
}

func TestBridgeTurnsAnAuthChallengeIntoAPass(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	h.sw.onB = func(in *inbound) { _ = in.dlg.Respond(407, "Proxy Authentication Required", nil) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 503 {
		t.Fatalf("want 503, got %v", err)
	}
}

func TestBridgeEndsACallWhoseAudioStops(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge, rtpTimeout: 1500 * time.Millisecond})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	<-h.sw.legBs
	legs := map[string]bool{}
	timeout := time.After(6 * time.Second)
	for len(legs) < 2 {
		select {
		case bye := <-h.sw.byes:
			legs[callIDOf(bye)] = true
		case <-timeout:
			t.Fatalf("silent call not ended on both legs: %v", legs)
		}
	}
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callIDOf(dlgA.InviteRequest)).EndedBy == endTimeout })
}

func TestBridgeRefusesItsOwnLegComingBack(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000, sip.NewHeader("X-Falcon-Leg", legPrefix("0123456789abcdef")+"-abc"))
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 482 {
		t.Fatalf("want 482, got %v", err)
	}
}

// A carrier chain strips X-Falcon-Leg. The loop is then the same caller
// and number while leg B rings. Falcon refuses the copy and ends its own
// leg B at once, so the switch stops trying carriers.
func TestBridgeEndsALoopWithoutTheLegHeader(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	copyResult := make(chan error, 1)
	h.sw.onB = func(in *inbound) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30002)
			copyResult <- err
		}()
		<-in.dlg.Context().Done()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 482 {
		t.Fatalf("the first call must end with 482, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the loop took %v to end", time.Since(start))
	}
	select {
	case err := <-copyResult:
		if !errors.As(err, &dr) || dr.Res.StatusCode != 482 {
			t.Fatalf("the copy must get 482, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the copy got no answer")
	}
}

// busyLog is a database whose writes wait until free is closed.
type busyLog struct {
	*store.SQLite
	free chan struct{}
}

func (l busyLog) InsertMediaCall(ctx context.Context, m store.MediaCall) (int64, error) {
	<-l.free
	return l.SQLite.InsertMediaCall(ctx, m)
}

func (l busyLog) SaveLiveCall(ctx context.Context, c store.LiveCall) error {
	<-l.free
	return l.SQLite.SaveLiveCall(ctx, c)
}

// A carried call is set up, answered, and hung up while the database takes
// no writes. Its rows are complete once the database is free again.
func TestCarriedCallDoesNotWaitForTheDatabase(t *testing.T) {
	free := make(chan struct{})
	release := sync.OnceFunc(func() { close(free) })
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, calls: func(db *store.SQLite) CallLog { return busyLog{db, free} }})
	t.Cleanup(release)
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("the call waited for the database: %v", err)
	}
	_ = dlgA.Ack(ctx)
	if err := dlgA.Bye(ctx); err != nil {
		t.Fatalf("caller bye: %v", err)
	}
	select {
	case <-h.sw.byes:
	case <-ctx.Done():
		t.Fatal("the far end was left up")
	}
	callID := callIDOf(dlgA.InviteRequest)
	if row := h.mediaRow(callID); row.ID != 0 {
		t.Fatalf("the test database was not busy: %+v", row)
	}
	release()
	waitFor(t, "row closed", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	if row := h.mediaRow(callID); row.Status != 200 || row.AnswerMS <= 0 || row.EndedBy != endCaller || row.EventID == 0 {
		t.Errorf("row %+v", row)
	}
	if rows, err := h.db.LiveCalls(context.Background()); err != nil || len(rows) != 0 {
		t.Errorf("%d ended calls are still saved as live, %v", len(rows), err)
	}
}

// A stop ends the context of the server. A call that Falcon carried while
// the database was busy must still get its row.
func TestStopKeepsTheRowOfACarriedCall(t *testing.T) {
	free := make(chan struct{})
	release := sync.OnceFunc(func() { close(free) })
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, calls: func(db *store.SQLite) CallLog { return busyLog{db, free} }})
	t.Cleanup(release)
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("carry: %v", err)
	}
	_ = dlgA.Ack(ctx)
	callID := callIDOf(dlgA.InviteRequest)
	h.cancel()
	release()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("bridge did not stop")
	}
	if row := h.mediaRow(callID); row.ID == 0 || row.AnswerMS <= 0 || row.EndMS <= 0 || row.EndedBy != endShutdown {
		t.Errorf("row %+v", row)
	}
	if rows, err := h.db.LiveCalls(context.Background()); err != nil || len(rows) != 0 {
		t.Errorf("%d ended calls are still saved as live, %v", len(rows), err)
	}
}

// failingLog is a database that does not take the row of a new call.
type failingLog struct {
	*store.SQLite
	failed *atomic.Bool
}

func (l failingLog) InsertMediaCall(ctx context.Context, m store.MediaCall) (int64, error) {
	if !l.failed.Swap(true) {
		return 0, errors.New("disk")
	}
	return l.SQLite.InsertMediaCall(ctx, m)
}

// Without its row a carried call is missing on its route and in the FAS
// counts.
func TestRowThatFailedIsWrittenAtTheEndOfTheCall(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, calls: func(db *store.SQLite) CallLog { return failingLog{db, new(atomic.Bool)} }})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	if err := dlgA.Bye(ctx); err != nil {
		t.Fatal(err)
	}
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "the row", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	if row := h.mediaRow(callID); row.Carry != CarryEvery || row.From == "" || row.Status != 200 || row.EndedBy != endCaller || row.EventID == 0 {
		t.Errorf("row %+v", row)
	}
}

// Main closes the database when Serve returns. A call that is being screened
// then must be done, or it is not stored. An operator can allow more time for
// the screening than setupDrain.
func TestStopWaitsForACallBeingScreened(t *testing.T) {
	h := newHarness(t, options{action: score.ActionReject, screenTime: setupDrain + 2*time.Second})
	screening, goOn := make(chan struct{}), make(chan struct{})
	h.screen.mu.Lock()
	h.screen.before = func() { close(screening); <-goOn }
	h.screen.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	answer := make(chan []int, 1)
	go func() { _, codes, _ := h.sw.call(ctx, h.bridgeAddr(), 30000); answer <- codes }()
	<-screening
	h.cancel()
	select {
	case <-h.done:
		t.Error("Serve returned while a call was being screened")
	case <-time.After(setupDrain + 200*time.Millisecond):
	}
	close(goOn)
	<-h.done
	if codes := <-answer; !slices.Contains(codes, 603) {
		t.Errorf("a call that must be rejected got %v", codes)
	}
	if events, err := h.db.Query(ctx, store.Filter{}); err != nil || len(events) != 1 {
		t.Errorf("%d calls stored, %v", len(events), err)
	}
}

// The end of a call can come while its answer is on the way. A call saved
// after its end would stay in the list of live calls, and the next start
// would hang it up again.
func TestNoCallIsSavedAfterItEnded(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "falcon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{calls: db, byID: map[string]*call{}, pending: map[string]pendingLeg{}}
	c := &call{s: srv, id: "ended", started: time.Now(), done: make(chan struct{})}
	srv.wg.Add(1)
	c.teardown(endCallee)
	srv.wg.Wait()
	c.mu.Lock()
	c.live = store.LiveCall{CallID: c.id, AInvite: "a", BInvite: "b", BOK: "ok", Saved: time.Now()}
	c.mu.Unlock()
	c.saveLive()
	c.mu.Lock()
	stored := c.stored
	c.mu.Unlock()
	if stored != nil {
		<-stored
	}
	if rows, err := db.LiveCalls(context.Background()); err != nil || len(rows) != 0 {
		t.Errorf("%d calls saved after the end, %v", len(rows), err)
	}
}

// The store reads 0 as never, and keeps a call with EndMS 0 out of the
// export for four hours.
func TestCallShorterThanAMillisecondHasEnded(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "falcon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{calls: db, byID: map[string]*call{}}
	now := time.Now()
	c := &call{s: srv, id: "short", started: now.Add(time.Minute), row: store.MediaCall{CallID: "short", StartedAt: now}, done: make(chan struct{})}
	if c.row.ID, err = db.InsertMediaCall(context.Background(), c.row); err != nil {
		t.Fatal(err)
	}
	srv.wg.Add(1)
	c.teardown(endCallee)
	srv.wg.Wait()
	if row, _, err := db.MediaCallByCallID(context.Background(), "short"); err != nil || row.EndMS != 1 || row.AnswerMS != 0 {
		t.Fatalf("row %+v, %v", row, err)
	}
}

// A crash leaves calls up on the switch. The next start hangs them up on
// both legs from what Falcon saved when the call was answered.
func TestRestartHangsUpCallsACrashLeftUp(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) { restartHangsUp(t, network) })
	}
}

func restartHangsUp(t *testing.T, network string) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, network: network})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("carry: %v", err)
	}
	_ = dlgA.Ack(ctx)
	legB := <-h.sw.legBs
	callA, callB := callIDOf(dlgA.InviteRequest), callIDOf(legB.req)
	waitFor(t, "saved row", 3*time.Second, func() bool {
		rows, _ := h.db.LiveCalls(context.Background())
		return len(rows) == 1 && rows[0].AOK != ""
	})

	nextPorts()
	restarted := newBridge(t, Config{
		Listen: "127.0.0.1", Peers: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, MediaIP: "127.0.0.1",
		RTPPortMin: portBase, RTPPortMax: portBase + 199, MaxCalls: 20, MaxDuration: time.Hour,
		RTPTimeout: 30 * time.Second, ScreenTimeout: time.Second, PassStatus: 503, Version: "test", InstallID: "fedcba9876543210",
	}, h.screen, fakeControls{mode: "enforce", fasMode: "monitor"}, h.sink, h.db)
	// Before sipgo serves the socket, a BYE would bind a second socket on
	// the same port and fail. The call must stay saved, not be dropped.
	rows, _ := h.db.LiveCalls(context.Background())
	early, cancelEarly := context.WithTimeout(context.Background(), 300*time.Millisecond)
	restarted.hangUpLeftovers(early, rows)
	cancelEarly()
	if left, _ := h.db.LiveCalls(context.Background()); len(left) != 1 {
		t.Fatalf("a call must stay saved until the switch confirms a BYE, %d rows left", len(left))
	}
	select {
	case bye := <-h.sw.byes:
		t.Fatalf("BYE for %s went out before SIP was up", callIDOf(bye))
	default:
	}
	if network == "tcp" {
		// Another switch can be back before the BYEs go out. They are not for it.
		go func() { _ = restarted.srv.ServeTCP(restarted.tcp) }()
		other := newFakeSwitch(t, "tcp")
		t.Cleanup(other.close)
		other.connect(ctx, restarted.tcp.Addr().String())
	}
	rctx, rcancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { _ = restarted.Serve(rctx); close(stopped) }()
	defer func() { rcancel(); <-stopped }()

	got := map[string]bool{}
	deadline := time.After(5 * time.Second)
	for len(got) < 2 {
		select {
		case bye := <-h.sw.byes:
			got[callIDOf(bye)] = true
		case <-deadline:
			t.Fatalf("BYE on %d legs, want both: %v", len(got), got)
		}
	}
	if !got[callA] || !got[callB] {
		t.Fatalf("BYE went to %v, want %s and %s", got, callA, callB)
	}
	waitFor(t, "row deleted", 3*time.Second, func() bool {
		rows, _ := h.db.LiveCalls(context.Background())
		return len(rows) == 0
	})
}

func TestByeFromSavedLegs(t *testing.T) {
	inviteA := "INVITE sip:+14155550100@10.0.0.9:5060 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKa\r\n" +
		"Record-Route: <sip:10.0.0.1;lr>\r\nRecord-Route: <sip:10.0.0.2;lr>\r\n" +
		"From: <sip:+13125550188@10.0.0.1>;tag=caller\r\nTo: <sip:+14155550100@10.0.0.9>\r\n" +
		"Call-ID: leg-a\r\nCSeq: 7 INVITE\r\nContact: <sip:sw@10.0.0.1:5070>\r\nContent-Length: 0\r\n\r\n"
	okA := "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKa\r\n" +
		"From: <sip:+13125550188@10.0.0.1>;tag=caller\r\nTo: <sip:+14155550100@10.0.0.9>;tag=falcon\r\n" +
		"Call-ID: leg-a\r\nCSeq: 7 INVITE\r\nContact: <sip:falcon@10.0.0.9:5060>\r\nContent-Length: 0\r\n\r\n"
	bye, err := byeFromSaved(inviteA, okA, byeAsCallee)
	if err != nil {
		t.Fatal(err)
	}
	if bye.Recipient.Host != "10.0.0.1" || bye.Recipient.Port != 5070 {
		t.Fatalf("leg A target %s", bye.Recipient.String())
	}
	if tag, _ := bye.From().Params.Get("tag"); tag != "falcon" {
		t.Fatalf("leg A From tag %q", tag)
	}
	if tag, _ := bye.To().Params.Get("tag"); tag != "caller" {
		t.Fatalf("leg A To tag %q", tag)
	}
	if r := bye.GetHeaders("Route"); len(r) != 2 || r[0].Value() != "<sip:10.0.0.1;lr>" {
		t.Fatalf("leg A routes %v", r)
	}
	if bye.CSeq().MethodName != sip.BYE || bye.CallID().Value() != "leg-a" {
		t.Fatalf("leg A %s %s", bye.CSeq().Value(), bye.CallID().Value())
	}

	inviteB := "INVITE sip:+14155550100@10.0.0.1:5060 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKb\r\n" +
		"From: <sip:+13125550188@10.0.0.9>;tag=falconb\r\nTo: <sip:+14155550100@10.0.0.1>\r\n" +
		"Call-ID: leg-b\r\nCSeq: 12 INVITE\r\nContact: <sip:falcon@10.0.0.9:5060>\r\nContent-Length: 0\r\n\r\n"
	okB := "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKb\r\n" +
		"Record-Route: <sip:10.0.0.3;lr>\r\nRecord-Route: <sip:10.0.0.4;lr>\r\n" +
		"From: <sip:+13125550188@10.0.0.9>;tag=falconb\r\nTo: <sip:+14155550100@10.0.0.1>;tag=far\r\n" +
		"Call-ID: leg-b\r\nCSeq: 12 INVITE\r\nContact: <sip:far@10.0.0.5:5080>\r\nContent-Length: 0\r\n\r\n"
	bye, err = byeFromSaved(inviteB, okB, byeAsCaller)
	if err != nil {
		t.Fatal(err)
	}
	if bye.Recipient.Host != "10.0.0.5" || bye.Recipient.Port != 5080 {
		t.Fatalf("leg B target %s", bye.Recipient.String())
	}
	if tag, _ := bye.From().Params.Get("tag"); tag != "falconb" {
		t.Fatalf("leg B From tag %q", tag)
	}
	if tag, _ := bye.To().Params.Get("tag"); tag != "far" {
		t.Fatalf("leg B To tag %q", tag)
	}
	if r := bye.GetHeaders("Route"); len(r) != 2 || r[0].Value() != "<sip:10.0.0.4;lr>" {
		t.Fatalf("leg B routes must be the 200 Record-Route reversed: %v", r)
	}
	if bye.Destination() != "10.0.0.4:5060" {
		t.Fatalf("leg B next hop %s", bye.Destination())
	}
	if bye.CSeq().SeqNo <= 12 {
		t.Fatalf("leg B CSeq %d must pass the INVITE", bye.CSeq().SeqNo)
	}
}

func TestSendsElsewhere(t *testing.T) {
	peer := netip.MustParseAddrPort("162.243.163.173:5060")
	cases := []struct {
		route *store.Route
		want  bool
	}{
		{nil, false},
		{&store.Route{Prefix: "9901"}, false},
		{&store.Route{Prefix: "7001", Target: "162.243.163.173:5080"}, false},
		{&store.Route{Prefix: "7001", Target: "52.50.165.204:5060"}, true},
		{&store.Route{Prefix: "7001", Target: "pbx.example.com:5060"}, true},
	}
	for _, c := range cases {
		if got := sendsElsewhere(c.route, peer); got != c.want {
			t.Errorf("%+v: got %v", c.route, got)
		}
	}
}

// With no customer that owns the caller, a call Falcon sends back to the
// switch is the switch's own outbound traffic.
func TestBridgeCallsBackToTheSwitchAreUsuallyOutbound(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000)
	h.screen.mu.Lock()
	usual := h.screen.last.Usual
	h.screen.mu.Unlock()
	if usual != "outbound" {
		t.Fatalf("usual %q", usual)
	}
}

// The INVITE goes out as one raw datagram. A sipgo client would keep
// retransmitting, and force-cancelling its transaction races sipgo's
// retransmit timer.
func TestBridgeIgnoresAddressesOutsideThePeerList(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge, peers: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	conn, err := net.DialUDP("udp", nil, h.br.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.LocalAddr().String()
	body := string(sdpFor(30000))
	invite := "INVITE sip:+14155550100@" + h.bridgeAddr() + " SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP " + local + ";branch=z9hG4bKstranger1;rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: <sip:+13125550188@" + local + ">;tag=s1\r\n" +
		"To: <sip:+14155550100@" + h.bridgeAddr() + ">\r\n" +
		"Call-ID: stranger-1@" + local + "\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Contact: <sip:+13125550188@" + local + ">\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	if _, err := conn.Write([]byte(invite)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 4096)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("a stranger got an answer: %q", buf[:n])
	}
	waitFor(t, "drop counted", 2*time.Second, func() bool { return h.br.Dropped() > 0 })
}

func TestVendorRouteLabelsStripsAndCarriesCleanCalls(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow})
	if _, err := h.db.PutRoute(context.Background(), store.Route{Prefix: "+1415", Label: "Vendor X", Strip: false, Carry: store.CarryAll}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.PutRoute(context.Background(), store.Route{Prefix: "+14155", Label: "Vendor Y", Strip: true, Carry: store.CarryAll}); err != nil {
		t.Fatal(err)
	}
	if err := h.br.ReloadRoutes(context.Background()); err != nil {
		t.Fatal(err)
	}
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("a route with carry all must carry a clean call: %v", err)
	}
	_ = dlgA.Ack(ctx)
	in := <-h.sw.legBs
	if in.req.Recipient.User != "550100" {
		t.Fatalf("longest prefix not stripped: %s", in.req.Recipient.User)
	}
	h.screen.mu.Lock()
	called := h.screen.last.Called
	h.screen.mu.Unlock()
	if called != in.req.Recipient.User {
		t.Fatalf("screened %q, called %q", called, in.req.Recipient.User)
	}
	_ = dlgA.Bye(ctx)
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	if row := h.mediaRow(callID); row.Route != "Vendor Y" || row.Carry != CarryRoute {
		t.Fatalf("row %+v", row)
	}
}

func TestShutdownHangsUpBothLegs(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	<-h.sw.legBs
	time.Sleep(200 * time.Millisecond)
	h.cancel()
	legs := map[string]bool{}
	timeout := time.After(6 * time.Second)
	for len(legs) < 2 {
		select {
		case bye := <-h.sw.byes:
			legs[callIDOf(bye)] = true
		case <-timeout:
			t.Fatalf("shutdown left a leg up: %v", legs)
		}
	}
}

// A shutdown while the far end rings answers the caller with 503 and
// cancels the far end, so no leg is left to answer into nothing.
func TestShutdownCancelsARingingFarEnd(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	cancelled := make(chan struct{}, 1)
	h.sw.onB = func(in *inbound) {
		_ = in.dlg.Respond(180, "Ringing", nil)
		<-in.dlg.Context().Done()
		cancelled <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	<-h.sw.legBs
	time.Sleep(200 * time.Millisecond)
	h.cancel()
	select {
	case err := <-result:
		var dr *sipgo.ErrDialogResponse
		if !errors.As(err, &dr) || dr.Res.StatusCode != 503 {
			t.Fatalf("caller: want 503, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller got no final answer")
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the ringing far end was not cancelled")
	}
}

func TestReinviteRefreshKeepsTheCallUp(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatal(err)
	}
	_ = dlgA.Ack(ctx)
	<-h.sw.legBs
	aPort := sdpPort(t, dlgA.InviteResponse.Body())
	re := sip.NewRequest(sip.INVITE, dlgA.InviteResponse.Contact().Address)
	re.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	re.SetBody(sdpFor(caller.port()))
	res, err := dlgA.Do(ctx, re)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("re-INVITE: %v %v", res, err)
	}
	if sdpPort(t, res.Body()) != aPort {
		t.Fatalf("re-INVITE answer moved the media: %d vs %d", sdpPort(t, res.Body()), aPort)
	}
	if h.br.Active() != 1 {
		t.Fatalf("active %d after refresh", h.br.Active())
	}
	_ = dlgA.Bye(ctx)
}

func TestFASMonitorRecordsRingbackAfterAnswer(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge, fasMode: "monitor"})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dlgA, _, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("monitor must answer at once: %v", err)
	}
	_ = dlgA.Ack(ctx)
	in := <-h.sw.legBs
	bPort := sdpPort(t, in.req.Body())
	audio := append(ringback(2000), speech(1500, 3)...)
	callee.send(bPort, audio, 33)
	_ = dlgA.Bye(ctx)
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "fas verdict", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	row := h.mediaRow(callID)
	if row.FAS != "ringback" || row.FASAction != "observed" || row.FASMS < 1500 || row.FASMS > 2800 {
		t.Fatalf("row %+v detail %s", row, row.FASDetail)
	}
	// The bridge writes the reason after the row.
	waitFor(t, "the fas reason on the event", 5*time.Second, func() bool {
		ev, _, _ := h.db.EventByCallID(context.Background(), callID)
		return slices.ContainsFunc(ev.Reasons, func(r score.Reason) bool { return r.Code == "fas_ringback" })
	})
	waitFor(t, "the message to the open pages", 5*time.Second, func() bool {
		h.sink.mu.Lock()
		defer h.sink.mu.Unlock()
		return slices.Contains(h.sink.told, fmt.Sprint("fas ", h.mediaRow(callID).EventID, " ", callID))
	})
}

func TestFASEnforceFailsAFalseAnswerBackToTheSwitch(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge, fasMode: "enforce"})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		in := <-h.sw.legBs
		callee.send(sdpPort(t, in.req.Body()), ringback(6000), 44)
	}()
	dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 480 {
		t.Fatalf("want 480 after a false answer, got %v (codes %v)", err, codes)
	}
	var seen []int
	for _, c := range codes {
		if c != 100 {
			seen = append(seen, c)
		}
	}
	if len(seen) == 0 || seen[0] != 183 {
		t.Fatalf("caller did not get early audio first: %v", codes)
	}
	select {
	case <-h.sw.byes:
	case <-time.After(3 * time.Second):
		t.Fatal("the false answer was left up")
	}
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	if row := h.mediaRow(callID); row.FAS != "ringback" || row.FASAction != "failed" || row.Status != 480 {
		t.Fatalf("row %+v", row)
	}
}

func TestFASEnforcePassesARealAnswerWhenThePersonSpeaks(t *testing.T) {
	h := newHarness(t, options{action: score.ActionChallenge, fasMode: "enforce"})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	started := time.Now()
	go func() {
		in := <-h.sw.legBs
		callee.send(sdpPort(t, in.req.Body()), speech(2000, 5), 55)
	}()
	dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("a real answer was not passed: %v %v", err, codes)
	}
	if d := time.Since(started); d > 1400*time.Millisecond {
		t.Fatalf("answer held %s, past the speech", d)
	}
	_ = dlgA.Ack(ctx)
	_ = dlgA.Bye(ctx)
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callID).EndMS > 0 })
	if row := h.mediaRow(callID); row.FAS != "" || row.Status != 200 {
		t.Fatalf("row %+v", row)
	}
}

// In PBX mode a clean call is carried, not passed back with 503, and the
// bridge tells the screen the direction it was set up with.
func TestBridgeCarriesEveryCallWhenCarryAllIsOn(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, direction: "outbound"})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port())
	if err != nil {
		t.Fatalf("a clean call must be carried: %v (codes %v)", err, codes)
	}
	_ = dlgA.Ack(ctx)
	select {
	case <-h.sw.legBs:
	case <-time.After(3 * time.Second):
		t.Fatal("no leg B for a clean call")
	}
	_ = dlgA.Bye(ctx)
	callID := callIDOf(dlgA.InviteRequest)
	waitFor(t, "row", 5*time.Second, func() bool { return h.mediaRow(callID).Carry == CarryEvery })
	h.screen.mu.Lock()
	dir := h.screen.last.Direction
	h.screen.mu.Unlock()
	if dir != "outbound" {
		t.Fatalf("direction %q", dir)
	}
}

// Signed INVITEs often pass 1300 bytes, and switches send them as UDP.
// The bridge must send its leg B over UDP at the same size.
func TestBridgeCarriesAnInviteLargerThanOneUDPPacket(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	caller, callee := newEndpoint(t), newEndpoint(t)
	h.sw.onB = answerWith(callee.port(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	identity := strings.Repeat("e", 1400) + ";info=<https://cert.example/shaken.crt>;alg=ES256;ppt=shaken"
	dlgA, codes, err := h.sw.call(ctx, h.bridgeAddr(), caller.port(), sip.NewHeader("Identity", identity))
	if err != nil {
		t.Fatalf("a large INVITE must be carried: %v (codes %v)", err, codes)
	}
	_ = dlgA.Ack(ctx)
	select {
	case in := <-h.sw.legBs:
		if got := in.req.GetHeader("Identity"); got == nil || got.Value() != identity {
			t.Fatal("leg B lost the Identity header")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no leg B for a large INVITE")
	}
	_ = dlgA.Bye(ctx)
}

func TestBridgeStillRejectsHardBlocksWhenCarryAllIsOn(t *testing.T) {
	h := newHarness(t, options{action: score.ActionReject, carryAll: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
	var dr *sipgo.ErrDialogResponse
	if !errors.As(err, &dr) || dr.Res.StatusCode != 603 {
		t.Fatalf("want 603, got %v", err)
	}
}

func TestCustomerOfReadsTheSwitchHeader(t *testing.T) {
	req := sip.NewRequest(sip.INVITE, sip.Uri{User: "+14155550100", Host: "127.0.0.1"})
	if got := customerOf(req); got != "" {
		t.Fatalf("no header gave %q", got)
	}
	req.AppendHeader(sip.NewHeader("X-Falcon-Customer", "  acme-wholesale "))
	if got := customerOf(req); got != "acme-wholesale" {
		t.Fatalf("customer %q", got)
	}
}

func TestDirectionOfFollowsTheSettingThenTheSwitch(t *testing.T) {
	req := sip.NewRequest(sip.INVITE, sip.Uri{User: "+14155550100", Host: "127.0.0.1"})
	auto := &Server{cfg: Config{Direction: "auto"}}
	if got := auto.directionOf(req); got != "" {
		t.Fatalf("auto with no header gave %q", got)
	}
	req.AppendHeader(sip.NewHeader("X-Falcon-Direction", "Outbound"))
	if got := auto.directionOf(req); got != "outbound" {
		t.Fatalf("header gave %q", got)
	}
	fixed := &Server{cfg: Config{Direction: "inbound"}}
	if got := fixed.directionOf(req); got != "inbound" {
		t.Fatalf("a fixed direction must win, got %q", got)
	}
}
