package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// connect opens the connection of the switch to Falcon.
func (sw *fakeSwitch) connect(ctx context.Context, bridge string) {
	sw.t.Helper()
	var uri sip.Uri
	if err := sip.ParseUri("sip:falcon@"+bridge, &uri); err != nil {
		sw.t.Fatal(err)
	}
	req := sip.NewRequest(sip.OPTIONS, uri)
	req.SetTransport("TCP")
	if _, err := sw.cli.Do(ctx, req); err != nil {
		sw.t.Fatal(err)
	}
}

// Over TCP too, leg B goes to its own address: not back to the caller, and
// not to another switch that connected to Falcon. It comes from the address
// that Falcon listens on, because the switch knows Falcon by it. So does the
// BYE. The Contact says TCP, or a real switch sends its ACK and BYE over UDP.
func TestCallOverTCPReachesItsFarEnd(t *testing.T) {
	for _, c := range []struct {
		name, host    string
		route, callee bool // the call takes a route, the far end hangs up
	}{
		{"route to another address", "127.0.0.1", true, false},
		{"back to the switch", "127.0.0.1", false, false},
		{"back to the switch, Falcon listens on all addresses", "0.0.0.0", false, false},
		{"back to the switch, Falcon listens on a second address", "127.0.0.2", false, false},
		{"route to another address, Falcon listens on a second address", "127.0.0.2", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			free, err := net.Listen("tcp", c.host+":0")
			if err != nil {
				t.Skipf("this machine has no %s: %v", c.host, err) // macOS
			}
			_ = free.Close()
			h := newHarness(t, options{action: score.ActionAllow, carryAll: true, network: "tcp", host: c.host})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			other := newFakeSwitch(t, "tcp")
			t.Cleanup(other.close)
			far := h.sw
			if c.route {
				far = other
				h.route(other.addr)
			} else {
				h.sw.connect(ctx, h.bridgeAddr())
				other.connect(ctx, h.bridgeAddr())
			}
			far.onB = answerWith(30002, true)
			result := make(chan error, 1)
			var dlgA *sipgo.DialogClientSession
			go func() {
				var err error
				dlgA, _, err = h.sw.call(ctx, h.bridgeAddr(), 30000)
				result <- err
			}()
			var in *inbound
			select {
			case in = <-far.legBs:
			case err := <-result:
				t.Fatalf("the far end got no call, the caller got %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("the far end got no call")
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			for _, contact := range []*sip.ContactHeader{in.req.Contact(), dlgA.InviteResponse.Contact()} {
				if transport, _ := contact.Address.UriParams.Get("transport"); transport != "tcp" {
					t.Fatalf("%s does not say TCP", contact)
				}
			}
			checkSource := func(req *sip.Request) {
				if from, _, _ := net.SplitHostPort(req.Source()); from != h.br.cfg.MediaIP {
					t.Fatalf("%s came from %s, Falcon is %s", req.Method, from, h.br.cfg.MediaIP)
				}
			}
			checkSource(in.req)
			_ = dlgA.Ack(ctx)
			hangUp, left, leg := dlgA.Bye, far, in.req
			if c.callee {
				hangUp, left, leg = in.dlg.Bye, h.sw, dlgA.InviteRequest
			}
			if err := hangUp(ctx); err != nil {
				t.Fatalf("bye: %v", err)
			}
			select {
			case bye := <-left.byes:
				if callIDOf(bye) != callIDOf(leg) {
					t.Fatalf("BYE on %s", callIDOf(bye))
				}
				checkSource(bye)
			case <-time.After(3 * time.Second):
				t.Fatal("the other leg was left up")
			}
		})
	}
}

// The CANCEL goes the way of its INVITE.
func TestCancelOverTCPReachesTheFarEnd(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, network: "tcp"})
	far := newFakeSwitch(t, "tcp")
	t.Cleanup(far.close)
	h.route(far.addr)
	rings, cancelled := make(chan struct{}), make(chan struct{})
	far.onB = func(in *inbound) {
		_ = in.dlg.Respond(180, "Ringing", nil)
		close(rings)
		<-in.dlg.Context().Done()
		close(cancelled)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _, _ = h.sw.call(ctx, h.bridgeAddr(), 30000) }()
	for _, step := range []struct {
		name string
		done chan struct{}
	}{{"call", rings}, {"CANCEL", cancelled}} {
		select {
		case <-step.done:
		case <-time.After(3 * time.Second):
			t.Fatalf("the far end got no %s", step.name)
		}
		cancel()
	}
	waitFor(t, "end of the call", 3*time.Second, func() bool { return h.br.Active() == 0 })
}

// Over TCP the transaction of a BYE can end before Respond returns. sipgo
// then returns that end as an error, although the 200 went out.
func TestByeWhoseTransactionIsOverHangsUpTheOtherLeg(t *testing.T) {
	for _, from := range []string{"caller", "far end", "far end that rings"} {
		t.Run(from, func(t *testing.T) {
			h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var codes []int
			sent := respondTx{respond: func(code int) error { codes = append(codes, code); return sip.ErrTransactionTerminated }}
			if from == "far end that rings" {
				h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
				result := make(chan error, 1)
				go func() {
					_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
					result <- err
				}()
				c := h.ringing()
				c.bye(h.byeWith(sip.HeaderParams{{K: "tag", V: "far"}}, c.b.InviteRequest.From().Params, c.bID, 1), sent)
				var dr *sipgo.ErrDialogResponse
				if err := <-result; !errors.As(err, &dr) || dr.Res.StatusCode != 480 {
					t.Fatalf("want 480, got %v", err)
				}
			} else {
				dlgA, c := h.answered(ctx)
				_ = dlgA.Ack(ctx)
				bye, other := h.byeWith(dlgA.InviteRequest.From().Params, dlgA.InviteResponse.To().Params, c.id, 1<<30), c.b.InviteRequest
				hungUp := &c.callerBye
				if from == "far end" {
					bye, other = h.byeWith(c.b.InviteResponse.To().Params, c.b.InviteRequest.From().Params, c.bID, 1), dlgA.InviteRequest
					hungUp = &c.calleeBye
				}
				c.bye(bye, sent)
				h.wantBye(other)
				// A second BYE whose 200 does not go out takes nothing back.
				c.bye(bye, respondTx{respond: func(int) error { return sip.ErrTransactionTransport }})
				if !hungUp.Load() {
					t.Fatal("the hangup is forgotten")
				}
			}
			if !slices.Equal(codes, []int{200}) {
				t.Fatalf("the BYE got %v", codes)
			}
		})
	}
}

// A BYE whose 200 did not go out ended nothing, so the caller gets what the
// far end says next.
func TestAnswerAfterARefusedByeIsTheAnswerOfTheFarEnd(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	refused := make(chan struct{})
	h.sw.onB = func(in *inbound) { <-refused; _ = in.dlg.Respond(486, "Busy Here", nil) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	c := h.ringing()
	c.bye(h.byeWith(sip.HeaderParams{{K: "tag", V: "far"}}, c.b.InviteRequest.From().Params, c.bID, 1),
		respondTx{respond: func(int) error { return sip.ErrTransactionTransport }})
	close(refused)
	var dr *sipgo.ErrDialogResponse
	if err := <-result; !errors.As(err, &dr) || dr.Res.StatusCode != 486 {
		t.Fatalf("want 486, got %v", err)
	}
	waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if row := h.mediaRow(c.id); row.EndedBy != endFailed || row.Status != 486 {
		t.Fatalf("row %+v", row)
	}
}

// The far end can end its INVITE with a 487 as soon as it has the 200 to its
// BYE. It hung up all the same.
func TestAnswerRightAfterTheByeIsAHangup(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true})
	answered := make(chan struct{})
	h.sw.onB = func(in *inbound) { <-answered; _ = in.dlg.Respond(487, "Request Terminated", nil) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.sw.call(ctx, h.bridgeAddr(), 30000)
		result <- err
	}()
	c := h.ringing()
	var got error
	c.bye(h.byeWith(sip.HeaderParams{{K: "tag", V: "far"}}, c.b.InviteRequest.From().Params, c.bID, 1),
		respondTx{respond: func(int) error { close(answered); got = <-result; return nil }})
	var dr *sipgo.ErrDialogResponse
	if !errors.As(got, &dr) || dr.Res.StatusCode != 480 {
		t.Fatalf("want 480, got %v", got)
	}
	waitFor(t, "row closed", 3*time.Second, func() bool { return h.mediaRow(c.id).EndMS > 0 })
	if row := h.mediaRow(c.id); row.EndedBy != endCallee || row.Status != 480 {
		t.Fatalf("row %+v", row)
	}
}

// A caller on TCP that takes no more bytes must not keep Falcon from
// stopping.
func TestStopWithATCPCallerThatReadsNothing(t *testing.T) {
	h := newHarness(t, options{action: score.ActionAllow, carryAll: true, network: "tcp"})
	h.route(h.sw.addr)
	h.sw.onB = func(in *inbound) { <-in.dlg.Context().Done() }
	conn, err := net.Dial("tcp", h.bridgeAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(4096)
	send := func(method string, n int, callID, body string) {
		_, err := fmt.Fprintf(conn, "%s sip:+12025550100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:9;branch=z9hG4bK%d\r\n"+
			"From: <sip:+12025550188@127.0.0.1>;tag=caller\r\nTo: <sip:+12025550100@127.0.0.1>\r\nCall-ID: %s\r\nCSeq: 1 %s\r\n"+
			"Contact: <sip:caller@127.0.0.1:9>\r\nContent-Length: %d\r\n\r\n%s", method, n, callID, method, len(body), body)
		if err != nil {
			t.Fatal(err)
		}
	}
	send("INVITE", 0, "stalled", string(sdpFor(30000)))
	h.ringing()
	// Each answer repeats the Call-ID. 16 MB is more than the socket takes.
	for n := range 400 {
		send("OPTIONS", n+1, strings.Repeat("x", 40_000), "")
	}
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(12 * time.Second):
		t.Fatal("the stop waits for a caller that reads nothing")
	}
}
