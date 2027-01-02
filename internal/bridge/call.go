package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/callerapi/falcon/internal/config"
	"github.com/callerapi/falcon/internal/fas"
	"github.com/callerapi/falcon/internal/httpapi"
	"github.com/callerapi/falcon/internal/media"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// Who ended a call.
const (
	endCaller   = "caller"
	endCallee   = "callee"
	endTimeout  = "timeout"
	endLimit    = "limit"
	endShutdown = "shutdown"
	endFalcon   = "falcon"
	endFailed   = "failed"
)

// ringTimeout ends a call the far end never answers. Switches give up
// sooner. This only bounds a lost CANCEL.
const ringTimeout = 3 * time.Minute

// headersToB are carried from the INVITE to the outbound leg. Supported,
// Require, and the session timer headers are not: Falcon does not do
// reliable provisionals or timers on the bridge.
var headersToB = []string{
	"P-Asserted-Identity", "P-Preferred-Identity", "Remote-Party-ID", "Privacy", "Identity",
	"Diversion", "History-Info", "P-Charge-Info", "Accept-Language",
}

func (s *Server) onInvite(req *sip.Request, tx sip.ServerTransaction) {
	if to := req.To(); to != nil && to.Params != nil && to.Params.Has("tag") {
		s.onReinvite(req, tx)
		return
	}
	peer, ok := s.admit(req)
	if !ok {
		return
	}
	route := s.routes.match(req.Recipient.User)
	backToSwitch := !sendsElsewhere(route, peer)
	if backToSwitch {
		if looped, owner := s.loopOf(req); looped {
			respond(req, tx, 482, "Loop Detected", nil)
			if owner != nil {
				owner.abortLoop()
			}
			return
		}
	}
	_ = tx.Respond(sip.NewResponseFromRequest(req, 100, "Trying", nil))
	received := time.Now()
	// A stop waits until the call is screened, or it would not be stored. It
	// does not cut the screening short, which could change the answer.
	running := s.track(&s.setups)
	if running {
		defer s.setups.Done()
	}
	base := context.WithoutCancel(s.base())
	usual := ""
	if backToSwitch {
		usual = config.DirectionOutbound
	}
	called := req.Recipient.User
	if route != nil && route.Strip {
		called = strings.TrimPrefix(called, route.Prefix)
	}
	if from := req.From(); from != nil {
		// sipgo writes a name that came without quotes in quotes. A backslash
		// at its end would escape the closing one.
		from.DisplayName = strings.TrimRight(from.DisplayName, `\`)
	}
	sctx, cancel := context.WithTimeout(base, s.cfg.ScreenTimeout)
	res, err := s.screen.Screen(sctx, httpapi.ScreenRequest{
		RawSIP: req.String(), SourceIP: sourceIP(req, peer), SourcePort: int(peer.Port()),
		Switch: "sip/" + peer.Addr().Unmap().String(), Received: received,
		Direction: s.directionOf(req), Customer: customerOf(req), Usual: usual, Called: called,
	})
	cancel()
	if err != nil {
		res = score.Result{Action: score.ActionAllow, Headers: map[string]string{"X-Falcon-Action": "allow", "X-Falcon-Error": err.Error()}}
	}
	fanoutEvery, cleanEvery := s.ctl.Sampling(base)
	d := s.policy.Decide(res, Rules{Mode: s.ctl.Mode(base), FanoutEvery: fanoutEvery, CleanEvery: cleanEvery, CarryAll: s.ctl.CarryAll(base)}, route)
	switch d.Plan {
	case Reject:
		status, reason := res.SIPStatus, res.SIPReason
		if status < 400 || status == 407 {
			status, reason = 603, "Decline"
		}
		respond(req, tx, status, firstNonEmpty(reason, reasonPhrase(status)), res.Headers)
		return
	case Pass:
		respond(req, tx, s.cfg.PassStatus, reasonPhrase(s.cfg.PassStatus), res.Headers)
		return
	}
	if s.Active() >= s.Capacity() {
		res.Headers["X-Falcon-Bridge"] = "full"
		respond(req, tx, s.cfg.PassStatus, reasonPhrase(s.cfg.PassStatus), res.Headers)
		return
	}
	offer, err := media.ParseSDP(req.Body())
	if err != nil {
		// No early offer: the bridge does not carry delayed-offer calls.
		res.Headers["X-Falcon-Bridge"] = "no-sdp"
		respond(req, tx, s.cfg.PassStatus, reasonPhrase(s.cfg.PassStatus), res.Headers)
		return
	}
	c := &call{
		s: s, id: callIDOf(req), peer: peer, host: s.mediaHost(peer.Addr()), started: received,
		route: route, reason: d.Reason, aReq: req, aTx: tx, aOffer: offer, done: make(chan struct{}),
	}
	if !running {
		res.Headers["X-Falcon-Bridge"] = "stopping"
		respond(req, tx, s.cfg.PassStatus, reasonPhrase(s.cfg.PassStatus), res.Headers)
		return
	}
	c.run()
}

func (s *Server) base() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// call is one bridged call: leg A from the switch, leg B back out.
type call struct {
	s       *Server
	id      string
	peer    netip.AddrPort
	host    string
	started time.Time
	route   *store.Route
	reason  string

	aReq   *sip.Request
	aTx    sip.ServerTransaction
	aOffer *media.SDP
	a      *sipgo.DialogServerSession
	b      *sipgo.DialogClientSession
	bID    string
	loop   string

	sockA, sockB *media.Socket
	relay        *media.Relay
	rec          *media.Recorder
	det          *fas.Detector
	row          store.MediaCall

	mu        sync.Mutex
	aSDP      []byte
	bSDP      []byte
	codec     string
	decodable bool
	earlySent bool
	finalSent bool
	connected bool
	answered  bool
	ringAt    time.Time
	answerAt  time.Time
	connectAt time.Time
	endAt     time.Time
	status    int
	endedBy   string
	fasAction string
	looped    bool
	live      store.LiveCall
	stopRing  context.CancelFunc
	stored    chan struct{}
	torn      sync.Once
	done      chan struct{}
	callerBye atomic.Bool  // the caller sent a BYE
	calleeBye atomic.Bool  // the far end sent a BYE
	calleeTag atomic.Value // the tag in that BYE: another phone can have sent it
	byeA      sync.Mutex   // held while a BYE to the caller is open
	byeB      sync.Mutex   // held while a BYE to the far end is open
	byeSent   bool         // under byeB: the far end got its BYE
}

// later runs one database write of this call after the ones before it, so
// that the call itself never waits for the database. stored closes when the
// last write is done. Once the call has ended no new write starts: finish
// waits only for the ones before, and a call saved after that would stay
// in the list of live calls.
func (c *call) later(write func()) {
	c.mu.Lock()
	if !c.endAt.IsZero() {
		c.mu.Unlock()
		return
	}
	before, stored := c.stored, make(chan struct{})
	c.stored = stored
	c.mu.Unlock()
	go func() {
		defer close(stored)
		if before != nil {
			<-before
		}
		write()
	}()
}

// dialogInvite is the INVITE the dialog owns. sipgo 1.6 clones it and
// puts the To tag on the clone. A response built from the original
// request gets a different tag, and the dialog then rejects the 200.
func (c *call) dialogInvite() *sip.Request {
	if c.a != nil && c.a.InviteRequest != nil {
		return c.a.InviteRequest
	}
	return c.aReq
}

// contact is where the other side sends its ACK and BYE. With no transport in
// it, a switch sends them over UDP (RFC 3263 4.1), also for a call over TCP.
func (c *call) contact() sip.Header {
	_, port := c.s.viaAddr()
	uri := sip.Uri{Scheme: "sip", User: "falcon", Host: c.host, Port: port}
	if sip.IsReliable(c.aReq.Transport()) {
		uri.UriParams = sip.HeaderParams{{K: "transport", V: sip.NetworkToLower(c.aReq.Transport())}}
	}
	return &sip.ContactHeader{Address: uri}
}

// run sets the call up. It returns once leg A has a final answer.
func (c *call) run() {
	s := c.s
	a, err := s.dua.ReadInvite(c.aReq, c.aTx)
	if err != nil {
		respond(c.aReq, c.aTx, s.cfg.PassStatus, reasonPhrase(s.cfg.PassStatus), map[string]string{"X-Falcon-Bridge": "no-contact"})
		return
	}
	c.a = a
	if c.sockA, err = s.ports.Allocate(); err == nil {
		c.sockB, err = s.ports.Allocate()
	}
	if err != nil {
		s.ports.Release(c.sockA)
		c.finalA(s.cfg.PassStatus, map[string]string{"X-Falcon-Bridge": "no-ports"})
		return
	}
	if !s.track(&s.wg) {
		s.ports.Release(c.sockA)
		s.ports.Release(c.sockB)
		c.finalA(s.cfg.PassStatus, map[string]string{"X-Falcon-Bridge": "stopping"})
		return
	}
	s.active.Add(1)
	c.det = fas.NewDetector(c.started)
	taps := media.Taps{fasTap{c.det}}
	if s.cfg.RecordingsDir != "" {
		if rec, err := media.NewRecorder(s.cfg.RecordingsDir, media.RecordingName(c.started, c.id), c.started, s.cfg.RecordMax); err == nil {
			c.rec = rec
			taps = append(taps, rec)
		} else {
			log.Printf("falcon bridge: recording off for %s: %v", c.id, err)
		}
	}
	c.relay = media.NewRelay(c.sockA, c.sockB, taps)
	c.relay.SetCodecs(media.SideA, c.aOffer.Codecs)
	_ = c.relay.SetRemote(media.SideA, c.aOffer.Addr, c.aOffer.Port)
	c.relay.Start()

	c.row = store.MediaCall{CallID: c.id, Carry: c.reason, StartedAt: c.started}
	if c.route != nil {
		c.row.Route = c.route.Label
	}
	if f := c.aReq.From(); f != nil {
		c.row.From = f.Address.User
	}
	c.row.To = c.aReq.Recipient.User
	wait, stopWait := context.WithTimeout(context.Background(), ringTimeout)
	c.stopRing = stopWait
	if !s.register(c, c.id) {
		// Falcon stops, and Serve can have missed this call.
		c.hangup(endShutdown)
		return
	}

	bReq, err := c.buildB()
	if err != nil {
		c.finalA(483, nil)
		c.teardown(endFailed)
		return
	}
	row := c.row
	c.later(func() {
		// Not with the context of the server: a stop ends that one, and a
		// call that Falcon carried while the database was busy would lose
		// its row.
		id, err := s.calls.InsertMediaCall(context.WithoutCancel(s.base()), row)
		if err != nil {
			log.Printf("falcon bridge: store %s: %v", c.id, err)
			return
		}
		c.mu.Lock()
		c.row.ID = id
		c.mu.Unlock()
	})
	key := loopKey(c.row.From, bReq.Recipient.User)
	s.markPending(key, c)
	b, err := s.dua.WriteInvite(s.base(), bReq, fromFalcon)
	if err != nil {
		stopWait()
		s.clearPending(key)
		log.Printf("falcon bridge: outbound leg for %s: %v", c.id, err)
		c.finalA(s.cfg.PassStatus, map[string]string{"X-Falcon-Bridge": "outbound-failed"})
		c.teardown(endFailed)
		return
	}
	c.mu.Lock()
	c.b, c.bID = b, callIDOf(bReq)
	c.row.LegBCallID = c.bID
	c.mu.Unlock()
	s.register(c, c.bID)

	callerGone := make(chan struct{})
	go func() {
		select {
		case <-a.Context().Done():
			if !c.isAnswered() {
				close(callerGone)
				stopWait()
			}
		case <-wait.Done():
		}
	}()
	err = c.waitAnswer(wait)
	s.clearPending(key)
	select {
	case <-callerGone:
		// The caller cancelled. The transaction layer answered 487.
		stopWait()
		c.dropAnswer()
		c.mu.Lock()
		c.status = 487
		c.mu.Unlock()
		c.teardown(endCaller)
		return
	case <-c.done:
		// Falcon ended the call while the far end rang: a shutdown or a
		// limit. Teardown cancelled the outbound leg.
		c.dropAnswer()
		return
	default:
	}
	stopWait()
	if err != nil {
		var dr *sipgo.ErrDialogResponse
		status, why := s.cfg.PassStatus, endFailed
		if c.isLooped() {
			status = 482
		} else if c.calleeBye.Load() {
			// The far end hung up while it rang. ReadBye ends WaitAnswer
			// before bye can end the call, so both must say the same.
			status, why = 480, endCallee
		} else if errors.As(err, &dr) {
			status = mapFailure(dr.Res.StatusCode, s.cfg.PassStatus)
			if dr.Res.StatusCode == 401 || dr.Res.StatusCode == 403 || dr.Res.StatusCode == 407 {
				log.Printf("falcon bridge: the switch refused Falcon's outbound leg with %d. Add %s as a customer with IP authentication.", dr.Res.StatusCode, c.host)
			}
		}
		c.finalA(status, nil)
		c.dropAnswer()
		c.teardown(why)
		return
	}
	now := time.Now()
	c.mu.Lock()
	c.answered, c.answerAt = true, now
	c.live = store.LiveCall{CallID: c.id, AInvite: c.aReq.String(), BInvite: bReq.String(), BOK: b.InviteResponse.String(), Saved: now}
	c.mu.Unlock()
	c.saveLive()
	c.det.Answer(now)
	if body := b.InviteResponse.Body(); len(body) > 0 {
		if err := c.applyAnswer(body); err != nil {
			log.Printf("falcon bridge: answer SDP for %s: %v", c.id, err)
		}
	}
	if err := b.Ack(s.base()); err != nil {
		log.Printf("falcon bridge: ACK for %s: %v", c.id, err)
	}
	if s.ctl.FASMode(s.base()) == config.FASEnforce && c.decodable {
		c.hold()
		return
	}
	c.connect()
}

// waitAnswer waits for the final answer of the far end. When wait ends
// first, it sends a CANCEL and reads on, because a 200 can cross the
// CANCEL. sipgo can send the CANCEL too, but it then drops that 200 unless
// the CANCEL itself gets a 200. FreeSWITCH answers it with 481.
func (c *call) waitAnswer(wait context.Context) error {
	answer, end := context.WithCancelCause(context.Background())
	defer end(nil)
	ringing := make(chan struct{})
	rings := sync.OnceFunc(func() { close(ringing) })
	stop := context.AfterFunc(wait, func() {
		// RFC 3261 9.1: no CANCEL before the first provisional response, and
		// no final answer 64*T1 after it means that none will come.
		select {
		case <-ringing:
		case <-answer.Done():
			return
		}
		limit := time.AfterFunc(64*sip.T1, func() { end(sipgo.WaitAnswerForceCancelErr) })
		defer limit.Stop()
		_, _ = c.s.cli.Do(answer, cancelOf(c.b.InviteRequest), fromFalcon)
		<-answer.Done()
	})
	defer stop()
	seen := 0
	opts := sipgo.AnswerOptions{OnResponse: func(res *sip.Response) error {
		seen++
		if res.IsProvisional() {
			rings()
		}
		if wait.Err() != nil {
			return nil // Falcon gave the call up. The caller must not hear it ring.
		}
		return c.onResponse(res)
	}}
	err := c.b.WaitAnswer(answer, opts)
	// sipgo's WaitAnswer returns after 11 responses and leaves the INVITE open.
	// A proxy that rings ten phones sends more (RFC 3261 16.7), so read on, also
	// when answer has ended: only WaitAnswer can close the INVITE then.
	for err != nil && seen > 10 && c.b.InviteResponse.IsProvisional() {
		seen = 0
		err = c.b.WaitAnswer(answer, opts)
	}
	if wait.Err() != nil {
		return wait.Err()
	}
	return err
}

// cancelOf builds the CANCEL for an INVITE that Falcon sent.
func cancelOf(invite *sip.Request) *sip.Request {
	req := sip.NewRequest(sip.CANCEL, invite.Recipient)
	for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
		sip.CopyHeaders(name, invite, req)
	}
	req.CSeq().MethodName = sip.CANCEL
	req.SetTransport(invite.Transport())
	return req
}

// dropAnswer hangs up a far end that answered a call Falcon gave up. Its
// 200 can cross Falcon's CANCEL. waitAnswer then keeps the 200 and returns
// an error.
func (c *call) dropAnswer() {
	if res := c.b.InviteResponse; res == nil || !res.IsSuccess() {
		return
	}
	c.mu.Lock()
	c.answered, c.answerAt = true, time.Now()
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.b.Ack(ctx)
	c.hangupB()
}

// buildB writes the INVITE back to the switch, or to a route's target,
// with Falcon's media address in the SDP.
func (c *call) buildB() (*sip.Request, error) {
	maxFwd := 70
	if mf := c.aReq.MaxForwards(); mf != nil {
		maxFwd = int(*mf) - 1
	}
	if maxFwd < 1 {
		return nil, errors.New("too many hops")
	}
	user := c.aReq.Recipient.User
	host, port := c.peer.Addr().Unmap().String(), 5060
	if via := c.aReq.Via(); via != nil && via.Port > 0 {
		port = via.Port
	}
	if c.route != nil {
		if c.route.Strip {
			user = strings.TrimPrefix(user, c.route.Prefix)
		}
		if t := strings.TrimSpace(c.route.Target); t != "" {
			if h, p, err := net.SplitHostPort(t); err == nil {
				host = h
				port, _ = strconv.Atoi(p)
			}
		}
	}
	recipient := sip.Uri{Scheme: "sip", User: user, Host: host, Port: port}
	req := sip.NewRequest(sip.INVITE, recipient)
	from := sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: c.row.From, Host: c.host}, Params: sip.NewParams()}
	if f := c.aReq.From(); f != nil {
		from.DisplayName = f.DisplayName
		from.Address = *f.Address.Clone()
	}
	from.Params.Add("tag", sip.GenerateTagN(16))
	req.AppendHeader(&from)
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: user, Host: host, Port: port}, Params: sip.NewParams()})
	mf := sip.MaxForwardsHeader(maxFwd)
	req.AppendHeader(&mf)
	req.AppendHeader(c.contact())
	for _, name := range headersToB {
		for _, h := range c.aReq.GetHeaders(name) {
			req.AppendHeader(sip.NewHeader(name, h.Value()))
		}
	}
	for _, h := range c.aReq.Headers() {
		name := h.Name()
		if strings.HasPrefix(strings.ToLower(name), "x-") && !strings.HasPrefix(strings.ToLower(name), "x-falcon-") {
			req.AppendHeader(sip.NewHeader(name, h.Value()))
		}
	}
	c.loop = legPrefix(c.s.cfg.InstallID) + "-" + randomHex(6)
	req.AppendHeader(sip.NewHeader("X-Falcon-Leg", c.loop))
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	c.mu.Lock()
	c.bSDP = c.aOffer.Rewrite(c.host, c.sockB.Port, true)
	body := c.bSDP
	c.mu.Unlock()
	req.SetBody(body)
	req.SetTransport(c.aReq.Transport())
	return req, nil
}

// onResponse passes ringing and early audio to the caller.
func (c *call) onResponse(res *sip.Response) error {
	if !res.IsProvisional() || res.StatusCode == 100 {
		return nil
	}
	c.mu.Lock()
	if c.ringAt.IsZero() {
		c.ringAt = time.Now()
	}
	c.mu.Unlock()
	if body := res.Body(); len(body) > 0 && c.applyAnswer(body) == nil {
		c.provisional(res.StatusCode, res.Reason, true)
		return nil
	}
	c.provisional(res.StatusCode, res.Reason, false)
	return nil
}

func (c *call) provisional(code int, reason string, withSDP bool) {
	c.mu.Lock()
	if c.finalSent {
		c.mu.Unlock()
		return
	}
	var body []byte
	if withSDP || c.earlySent {
		body = c.aSDP
		c.earlySent = c.earlySent || body != nil
	}
	c.mu.Unlock()
	headers := []sip.Header{c.contact()}
	if body != nil {
		headers = append(headers, sip.NewHeader("Content-Type", "application/sdp"))
	}
	if err := c.a.Respond(code, firstNonEmpty(reason, "Session Progress"), body, headers...); err != nil {
		log.Printf("falcon bridge: %d to caller for %s: %v", code, c.id, err)
	}
}

// applyAnswer points the relay at the far end and builds the SDP the
// caller gets.
func (c *call) applyAnswer(body []byte) error {
	ans, err := media.ParseSDP(body)
	if err != nil {
		return err
	}
	if err := c.relay.SetRemote(media.SideB, ans.Addr, ans.Port); err != nil {
		return err
	}
	c.relay.SetCodecs(media.SideB, ans.Codecs)
	_, name := ans.Codec()
	c.mu.Lock()
	c.aSDP = ans.Rewrite(c.host, c.sockA.Port, false)
	c.codec = name
	c.decodable = !ans.Encrypted() && media.DecoderFor(name) != nil
	c.mu.Unlock()
	return nil
}

// connect answers the caller with Falcon's SDP. It returns after the ACK.
func (c *call) connect() {
	c.mu.Lock()
	if c.finalSent {
		c.mu.Unlock()
		// The call ended before Falcon's ACK, too early for a BYE.
		c.hangupB()
		return
	}
	c.finalSent, c.connected, c.connectAt, c.status = true, true, time.Now(), 200
	body := c.aSDP
	c.mu.Unlock()
	res := sip.NewResponseFromRequest(c.dialogInvite(), 200, "OK", body)
	res.AppendHeader(c.contact())
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	res.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO"))
	c.mu.Lock()
	c.live.AOK = res.String()
	c.mu.Unlock()
	c.saveLive()
	go c.watch()
	if err := c.a.WriteResponse(res); err != nil {
		// sipgo reads ACK and BYE in two goroutines. A BYE that is read
		// first also ends the wait for the ACK. Hang up here too: a BYE
		// from before Falcon's ACK could not end the far end.
		why := endCaller
		if errors.Is(err, sip.ErrTransactionCanceled) {
			// The caller cancelled first. It got 487, and never this 200.
			c.mu.Lock()
			c.connected, c.status = false, 487
			c.mu.Unlock()
		} else if !c.callerBye.Load() {
			why = endFalcon
			log.Printf("falcon bridge: caller did not confirm %s: %v", c.id, err)
		}
		c.hangup(why)
	}
}

// hold keeps the caller on early audio until a person speaks. A false
// answer is never passed on: ringing or busy after the answer fails the
// call back to the switch, which routes it again.
func (c *call) hold() {
	c.mu.Lock()
	c.fasAction = "held"
	early := c.earlySent
	c.mu.Unlock()
	if !early {
		c.provisional(183, "Session Progress", true)
	}
	timer := time.NewTimer(c.s.cfg.FASHold)
	defer timer.Stop()
	heard := false
	for {
		select {
		case sig := <-c.det.Signals():
			switch sig {
			case fas.SpeechStarted:
				c.connect()
				return
			case fas.ToneHeard:
				heard = true
				timer.Reset(c.s.cfg.FASMaxRingback)
			case fas.SITHeard:
				c.failAnswered(480)
				return
			}
		case <-timer.C:
			if heard {
				c.failAnswered(480)
				return
			}
			c.connect()
			return
		case <-c.a.Context().Done():
			c.hangupB()
			c.mu.Lock()
			c.status = 487
			c.mu.Unlock()
			c.teardown(endCaller)
			return
		case <-c.b.Context().Done():
			c.finalA(480, nil)
			c.teardown(endCallee)
			return
		case <-c.done:
			c.hangupB()
			return
		}
	}
}

// failAnswered drops a far end that answered falsely and tells the switch
// the call failed, so the caller is not billed and the switch reroutes.
func (c *call) failAnswered(status int) {
	c.mu.Lock()
	c.fasAction = "failed"
	c.mu.Unlock()
	c.hangupB()
	c.finalA(status, map[string]string{"X-Falcon-FAS": "failed"})
	c.teardown(endFalcon)
}

// finalA sends one final failure to an unanswered caller. It writes before
// it returns, and a second call waits for that: sipgo ends an INVITE
// transaction that has no final response when the INVITE handler returns. The
// response would be lost, or repeated for 32 seconds because no ACK matches.
func (c *call) finalA(status int, headers map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finalSent {
		return
	}
	c.finalSent, c.status = true, status
	res := sip.NewResponseFromRequest(c.dialogInvite(), status, reasonPhrase(status), nil)
	for k, v := range headers {
		res.AppendHeader(sip.NewHeader(k, v))
	}
	if err := c.aTx.Respond(res); err != nil {
		log.Printf("falcon bridge: %d to caller for %s: %v", status, c.id, err)
	}
}

// abortLoop ends a leg B that came back to Falcon. The switch would
// otherwise try each of its carriers, and each one comes back.
func (c *call) abortLoop() {
	c.mu.Lock()
	c.looped = true
	stop := c.stopRing
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (c *call) isLooped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.looped
}

func (c *call) isAnswered() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answered
}

// watch ends a connected call whose audio stopped or that ran too long.
func (c *call) watch() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			c.mu.Lock()
			since := c.connectAt
			c.mu.Unlock()
			if last := c.relay.LastPacket(); last.After(since) {
				since = last
			}
			if c.s.cfg.RTPTimeout > 0 && time.Since(since) > c.s.cfg.RTPTimeout {
				c.hangup(endTimeout)
				return
			}
			if c.s.cfg.MaxDuration > 0 && time.Since(c.started) > c.s.cfg.MaxDuration {
				c.hangup(endLimit)
				return
			}
		}
	}
}

func (c *call) ack(req *sip.Request, tx sip.ServerTransaction) {
	if callIDOf(req) == c.id && c.a != nil {
		_ = c.a.ReadAck(req, tx)
	}
}

// answeredBye is the transaction of a BYE that has its 200. ReadBye must not
// send another one.
type answeredBye struct{ sip.ServerTransaction }

func (answeredBye) Respond(*sip.Response) error { return nil }

// bye ends the other leg the moment one leg hangs up. Leaving the far
// end up after the caller hangs up is the false answer the bridge exists
// to prevent.
func (c *call) bye(req *sip.Request, tx sip.ServerTransaction) {
	ok := c.inDialog(req)
	if ok {
		hungUp := &c.calleeBye
		if callIDOf(req) == c.id {
			hungUp = &c.callerBye
		}
		// Before the 200, because the next message of that side can follow it
		// at once, and before ReadBye, because that wakes run and connect.
		before := hungUp.Swap(true)
		// Not left to ReadBye. Over TCP the transaction can end before Respond
		// returns, and sipgo returns that end as an error, although the 200
		// went out. A BYE whose 200 did not go out ends nothing.
		err := tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
		ok = err == nil || errors.Is(err, sip.ErrTransactionTerminated)
		hungUp.Store(ok || before) // A BYE before this one can have ended the leg.
	}
	if !ok {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	switch callIDOf(req) {
	case c.id:
		_ = c.a.ReadBye(req, answeredBye{tx})
		c.hangupB()
		c.teardown(endCaller)
	case c.bID:
		theirs, _ := tagsOf(req)
		c.calleeTag.Store(theirs)
		_ = c.b.ReadBye(req, answeredBye{tx})
		c.finalA(480, nil)
		c.hangupA()
		c.teardown(endCallee)
	}
}

// inDialog reports whether a BYE belongs to its leg. sipgo does not compare
// the tags. When a proxy rings two phones and both answer, the BYE of the
// second one has the Call-ID of the call that is up.
func (c *call) inDialog(req *sip.Request) bool {
	theirs, ours := tagsOf(req)
	if callIDOf(req) == c.id {
		caller, falcon := tagsOf(c.a.InviteRequest)
		return theirs == caller && ours == falcon && req.CSeq().SeqNo >= c.a.InviteRequest.CSeq().SeqNo
	}
	if falcon, _ := tagsOf(c.b.InviteRequest); ours != falcon {
		return false
	}
	if !c.isAnswered() {
		return true // The tag of the far end is not known yet.
	}
	_, farEnd := tagsOf(c.b.InviteResponse)
	return theirs == farEnd
}

// tagsOf returns the From and the To tag of a message. RFC 3261 allows
// "; TAG = x", and sipgo keeps the spaces and the case. A BYE refused for
// that would leave a call up.
func tagsOf(m sip.Message) (from, to string) {
	tag := func(params sip.HeaderParams) string {
		for _, p := range params {
			if strings.EqualFold(strings.TrimSpace(p.K), "tag") {
				return strings.TrimSpace(p.V)
			}
		}
		return ""
	}
	if h := m.From(); h != nil {
		from = tag(h.Params)
	}
	if h := m.To(); h != nil {
		to = tag(h.Params)
	}
	return from, to
}

// hangup ends both legs: timeout, length limit, shutdown, or a failed ACK.
func (c *call) hangup(why string) {
	c.finalA(503, nil)
	c.hangupB()
	c.hangupA()
	c.teardown(why)
}

// hangupA hangs up a caller that connect answered, with one BYE. Call finalA
// first: it fails a caller with no final answer yet, and connect then sends
// none. The lock makes a second hangup wait for the end of the first BYE.
func (c *call) hangupA() {
	c.byeA.Lock()
	defer c.byeA.Unlock()
	c.mu.Lock()
	connected := c.connected
	c.mu.Unlock()
	// A caller that hung up gets no BYE. sipgo would send one when it reads
	// the ACK of the caller after its BYE. The CSeq has moved once a BYE went
	// out. A hangup that waited in vain for the ACK sent none.
	if !connected || c.callerBye.Load() || c.a.CSEQ() != c.a.InviteRequest.CSeq().SeqNo {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The 200 may still be on its way out. Bye panics on a dialog with no
	// response, and sends nothing on one that only rang.
	states := c.a.StateRead()
	if c.a.LoadState() < sip.DialogStateEstablished {
		select {
		case <-states:
		case <-ctx.Done():
			return
		}
	}
	_ = c.a.Bye(ctx)
}

// hangupB hangs up a far end that answered, with one BYE. None can go out
// before Falcon's ACK, so a hangup that comes earlier leaves it to a later
// one. The lock makes a second hangup wait for the end of the first BYE. A
// far end that hung up gets none, also when Falcon's ACK confirmed its dialog
// again. A BYE of another phone does not count.
func (c *call) hangupB() {
	if !c.isAnswered() {
		return
	}
	c.byeB.Lock()
	defer c.byeB.Unlock()
	_, farEnd := tagsOf(c.b.InviteResponse)
	if c.byeSent || c.calleeTag.Load() == farEnd || c.b.LoadState() != sip.DialogStateConfirmed {
		return
	}
	c.byeSent = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.b.Bye(ctx)
}

// hangupLoser hangs up a phone whose 200 is not the one Falcon took. It sends
// its 200 again until it gets an ACK, so one that is too early here comes back.
func (c *call) hangupLoser(ok *sip.Response) {
	if callIDOf(ok) == c.id || !c.isAnswered() {
		return
	}
	_, winner := tagsOf(c.b.InviteResponse)
	if _, tag := tagsOf(ok); tag == winner {
		return
	}
	bye, err := byeAsCaller(c.b.InviteRequest, ok)
	if err != nil {
		return
	}
	ack := bye.Clone()
	ack.Method = sip.ACK
	ack.ReplaceHeader(&sip.CSeqHeader{SeqNo: c.b.InviteRequest.CSeq().SeqNo, MethodName: sip.ACK})
	_ = c.s.cli.WriteRequest(ack, fromFalcon)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = c.s.cli.Do(ctx, bye, fromFalcon)
}

// teardown releases the call once: audio, ports, the FAS verdict, the
// stored row, the call outcome, and the recording.
func (c *call) teardown(why string) {
	c.torn.Do(func() {
		c.mu.Lock()
		c.endAt = time.Now()
		if c.endedBy == "" {
			c.endedBy = why
		}
		stopRing, bID := c.stopRing, c.bID
		c.mu.Unlock()
		close(c.done)
		// A far end that still rings gets a CANCEL.
		if stopRing != nil {
			stopRing()
		}
		if c.relay != nil {
			c.relay.Close()
		}
		c.s.ports.Release(c.sockA)
		c.s.ports.Release(c.sockB)
		c.s.unregister(c.id, bID)
		c.s.active.Add(-1)
		go c.finish()
	})
}

func (c *call) finish() {
	defer c.s.wg.Done()
	c.mu.Lock()
	stored := c.stored
	c.mu.Unlock()
	if stored != nil {
		<-stored
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c.mu.Lock()
	row := c.row
	ms := func(t time.Time) int {
		if t.IsZero() {
			return 0
		}
		// 0 means never: a call with EndMS 0 counts as still up.
		return max(1, int(t.Sub(c.started)/time.Millisecond))
	}
	row.RingMS, row.AnswerMS, row.ConnectMS, row.EndMS = ms(c.ringAt), ms(c.answerAt), ms(c.connectAt), ms(c.endAt)
	row.EndedBy, row.Status, row.Codec, row.FASAction = c.endedBy, c.status, c.codec, c.fasAction
	answered, decodable, connected := c.answered, c.decodable, c.connected
	connectAt, endAt := c.connectAt, c.endAt
	if !connected {
		row.ConnectMS = 0 // The caller cancelled before Falcon's 200.
	}
	saved := c.live.BOK != ""
	c.mu.Unlock()
	if saved {
		if err := c.s.calls.DeleteLiveCall(ctx, c.id); err != nil {
			log.Printf("falcon bridge: forget ended call %s: %v", c.id, err)
		}
	}
	if c.relay != nil {
		row.PacketsA, row.PacketsB = c.relay.Packets(media.SideA), c.relay.Packets(media.SideB)
	}
	var verdict fas.Verdict
	if answered && decodable {
		verdict = c.det.Verdict(endAt)
		if verdict.Kind != fas.Clean {
			row.FAS, row.FASMS = string(verdict.Kind), verdict.FalseMS
			if row.FASAction == "" {
				row.FASAction = "observed"
			}
		} else if row.FASAction == "held" {
			row.FASAction = ""
		}
		if b, err := json.Marshal(verdict.Detail); err == nil {
			row.FASDetail = b
		}
	}
	if c.rec != nil {
		if rel, secs, err := c.rec.Finish(); err == nil {
			row.Recording, row.Seconds = rel, secs
		} else if !errors.Is(err, media.ErrEmpty) {
			log.Printf("falcon bridge: recording for %s: %v", c.id, err)
		}
	}
	ev, found, _ := c.s.calls.EventByCallID(ctx, c.id)
	if found {
		row.EventID = ev.ID
	}
	if row.ID == 0 && stored != nil { // The database did not take the row at the start.
		var err error
		if row.ID, err = c.s.calls.InsertMediaCall(ctx, row); err != nil {
			log.Printf("falcon bridge: store %s: %v", c.id, err)
		}
	}
	if row.ID != 0 {
		if err := c.s.calls.UpdateMediaCall(ctx, row); err != nil {
			log.Printf("falcon bridge: store %s: %v", c.id, err)
		}
	}
	if found && verdict.Kind != fas.Clean {
		_ = c.s.calls.NoteReason(ctx, ev.ID, score.Reason{Code: "fas_" + string(verdict.Kind), Detail: fasDetail(verdict, row.FASAction), Category: "fas"})
		if c.s.sink != nil {
			c.s.sink.CallChanged("fas", ev.ID, c.id)
		}
	}
	if found {
		dur := 0
		if connected {
			dur = int(endAt.Sub(connectAt).Seconds())
		}
		_, _ = c.s.calls.SetOutcome(ctx, c.id, store.Outcome{Answered: connected, DurationS: dur, HangupCause: "bridge_" + row.EndedBy})
	}
	if row.Recording != "" && c.s.sink != nil {
		c.s.sink.IngestRecording(ctx, media.Recording{CallID: c.id, MediaCallID: row.ID, From: row.From, To: row.To, Path: row.Recording, Seconds: row.Seconds})
	}
}

func fasDetail(v fas.Verdict, action string) string {
	secs := float64(v.FalseMS) / 1000
	var what string
	switch v.Kind {
	case fas.Ringback:
		what = fmt.Sprintf("Ringback for %.1f s after the answer", secs)
	case fas.Busy:
		what = "Busy tone after the answer"
	case fas.SIT:
		what = "Intercept tones after the answer"
	case fas.DeadAir:
		what = fmt.Sprintf("No audio for %.1f s after the answer", secs)
	}
	switch action {
	case "held":
		return what + ". Falcon held the answer until a person spoke."
	case "failed":
		return what + ". Falcon failed the call back to the switch."
	}
	return fmt.Sprintf("%s. %.1f s were billed falsely.", what, secs)
}

// mapFailure turns the outbound leg's failure into the answer the switch
// gets for the original call. An answer that means Falcon is set up wrong
// becomes the pass status, so the switch still moves to its next vendor.
func mapFailure(status, pass int) int {
	switch {
	case status == 401 || status == 403 || status == 407 || status == 482 || status == 483:
		return pass
	case status >= 300 && status < 400:
		return pass
	case status >= 400:
		return status
	}
	return pass
}

// fasTap feeds the callee's audio to the FAS detector.
type fasTap struct{ det *fas.Detector }

func (t fasTap) Audio(side media.Side, _, _ uint32, pcm []int16, at time.Time) {
	if side == media.SideB {
		t.det.Feed(pcm, at)
	}
}

// directionOf is the fixed direction, or what the switch says in
// X-Falcon-Direction. Empty leaves it to the screen.
func (s *Server) directionOf(req *sip.Request) string {
	switch s.cfg.Direction {
	case config.DirectionInbound, config.DirectionOutbound:
		return s.cfg.Direction
	}
	if h := req.GetHeader("X-Falcon-Direction"); h != nil {
		switch v := strings.ToLower(strings.TrimSpace(h.Value())); v {
		case config.DirectionInbound, config.DirectionOutbound:
			return v
		}
	}
	return ""
}

// customerOf is the account the switch names in X-Falcon-Customer, for the
// outbound checks. Most switches can add a header to a carrier route.
func customerOf(req *sip.Request) string {
	h := req.GetHeader("X-Falcon-Customer")
	if h == nil {
		return ""
	}
	v := strings.TrimSpace(h.Value())
	if len(v) > 64 {
		v = v[:64]
	}
	return v
}

// sourceIP is the address the switch reports: X-Source-IP, else the hop
// below the switch in Via, else the switch itself.
func sourceIP(req *sip.Request, peer netip.AddrPort) string {
	if h := req.GetHeader("X-Source-IP"); h != nil && strings.TrimSpace(h.Value()) != "" {
		return hostOnly(h.Value())
	}
	vias := req.GetHeaders("Via")
	if len(vias) >= 2 {
		if v, ok := vias[1].(*sip.ViaHeader); ok {
			if r, ok := v.Params.Get("received"); ok && r != "" {
				return r
			}
			if v.Host != "" {
				return v.Host
			}
		}
	}
	return peer.Addr().Unmap().String()
}

func hostOnly(v string) string {
	v = strings.TrimSpace(v)
	if h, _, err := net.SplitHostPort(v); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(v, "[]")
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// onReinvite answers a session refresh or a hold on either leg with that
// leg's current SDP. The far end may move its media. The bridge keeps
// relaying and does not renegotiate the other leg.
func (s *Server) onReinvite(req *sip.Request, tx sip.ServerTransaction) {
	c := s.lookup(callIDOf(req))
	if c == nil {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	c.refresh(req, tx)
}

func (c *call) refresh(req *sip.Request, tx sip.ServerTransaction) {
	side, sdp := media.SideA, c.currentSDP(media.SideA)
	if callIDOf(req) != c.id {
		side, sdp = media.SideB, c.currentSDP(media.SideB)
		if c.b != nil {
			_ = c.b.ReadRequest(req, tx)
		}
	} else if c.a != nil {
		_ = c.a.ReadRequest(req, tx)
	}
	if body := req.Body(); len(body) > 0 {
		if offer, err := media.ParseSDP(body); err == nil && offer.Port > 0 {
			_ = c.relay.SetRemote(side, offer.Addr, offer.Port)
		}
	}
	withSDP := req.Method == sip.INVITE || (len(req.Body()) > 0 && req.Method == sip.UPDATE)
	var res *sip.Response
	if withSDP && len(sdp) > 0 {
		res = sip.NewResponseFromRequest(req, 200, "OK", sdp)
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	} else {
		res = sip.NewResponseFromRequest(req, 200, "OK", nil)
	}
	res.AppendHeader(c.contact())
	_ = tx.Respond(res)
}

func (c *call) currentSDP(side media.Side) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if side == media.SideB {
		return c.bSDP
	}
	return c.aSDP
}
