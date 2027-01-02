# Switch adapters

Falcon scores the SIP request and returns an action. There are three ways
to ask:

1. `POST /v1/screen` over HTTP from a script hook in the switch.
2. Send the INVITE to Falcon over SIP. Falcon answers as a redirect server:
   302 to continue, 603 to drop. This is for switches with no script hook.
3. Add Falcon to the switch as a carrier and as a customer. Falcon is the
   call bridge: it fails clean calls back with 503 and carries the
   suspicious ones, so it can record them and catch false answers.

In the first two ways the switch keeps signaling and media. Fail open if
Falcon does not answer. Every adapter here does.

## Which adapter for which platform

| Platform | Adapter | Tested |
| --- | --- | --- |
| Asterisk 16 to 21, FreePBX, Issabel, VitalPBX, PBX in a Flash, Wazo | `asterisk/falcon.agi` (AGI) or `asterisk/falcon_ari.py` (ARI) | Real Asterisk 20 container in CI for both, plus an AGI harness |
| FreeSWITCH 1.10, FusionPBX | `freeswitch/falcon.lua` | Real FreeSWITCH 1.10 container with `mod_curl` in CI, plus a Lua harness |
| Kamailio 5.x | `kamailio/falcon.cfg`, or `kamailio/falcon_async.cfg` for a busy proxy | Real Kamailio 5.5 container in CI, both routes |
| OpenSIPS 3.x | `opensips/falcon.cfg`, or `opensips/falcon_async.cfg` for a busy proxy | Real OpenSIPS 3.6 container in CI, both routes |
| Sansay VSXi, Sippy, PortaSwitch, Telinta, Metaswitch, Ribbon, Oracle SBC, AudioCodes, Cisco CUBE, TelcoBridges, BroadWorks, VOS3000, and any switch that can route to a SIP redirect server | SIP redirect listener, no adapter file | UDP and TCP tests, `sipsend` in CI |
| Any class 4 or class 5 switch that routes to a carrier and accepts a customer by IP | Call bridge, no adapter file | B2BUA tests with real RTP, `sipsend` against the binary in CI |
| Telnyx Call Control (Voice API v2) | `telnyx/falcon.js` in your webhook handler | Node harness in CI: signed webhooks, all three enforcement postures, outbound, outcome |
| Telnyx SIP connection | The adapter of the switch it points at; see [Telnyx](#sip-connection) for the connection settings | Through that switch's tests |
| 2600Hz Kazoo | HTTP from a Pivot callflow | Not yet |
| Twilio, Bandwidth, Vonage, Plivo, SignalWire | HTTP from your voice webhook | Not yet |

Platforms with no call hook and no redirect routing cannot use Falcon
in line. 3CX and Yeastar are in that group.

## HTTP request

```http
POST /v1/screen HTTP/1.1
Host: 127.0.0.1:8090
Content-Type: application/json
X-Falcon-Token: replace-me
```

```json
{
  "switch": "asterisk",
  "source_ip": "203.0.113.10",
  "raw_sip": "INVITE sip:+15551212@carrier.example SIP/2.0\r\n..."
}
```

You can send selected headers instead of the raw message:

```json
{
  "switch": "kamailio",
  "method": "INVITE",
  "request_uri": "sip:+15551212@carrier.example",
  "source_ip": "203.0.113.10",
  "headers": {
    "From": "<sip:+14155550100@origin.example>;tag=1",
    "To": "<sip:+15551212@carrier.example>",
    "Call-ID": "abc@host",
    "User-Agent": "Asterisk PBX 20",
    "Content-Type": "application/sdp",
    "Identity": ""
  }
}
```

Send the `Content-Type` of the INVITE. Falcon uses it to tell an INVITE
with an audio offer from one without. When a request has no
`Content-Type` and no body, Falcon does not score the offer.

Send `P-Asserted-Identity`. If the call has none, send `Remote-Party-ID`.
Falcon reads the number behind a hidden caller ID there. The Asterisk and
FreeSWITCH adapters send only the first `Remote-Party-ID` header. When that one
names the called party, or is empty on Asterisk, Falcon judges the call as one
without the header.

An INVITE can have two `P-Asserted-Identity` headers, one with a name and one with
the number. When the name is first, send both in one value with a comma between
them. When the number is first, send only that header. Also send only the first
header when a display name in one of them has broken quotes. Falcon can not see in
one value where the first header ended, so it would read neither address. The
Kamailio and OpenSIPS adapters do this. The Asterisk and FreeSWITCH adapters
always send only the first one.

A switch that signs the call on the way out, after the screen, sends what
it will sign with. The INVITE it screens has no Identity header yet:

```json
{
  "signing": {
    "attest": "A",
    "origid": "00000000-0000-4000-8000-000000000001",
    "x5u": "https://cert.example/shaken/signer.crt"
  }
}
```

Falcon fetches the certificate and names the signer. The event shows
`switch signs` with the attestation. There is no signature to check, so
`verstat` stays empty and `missing_identity` is not charged. An Identity
header on the INVITE always wins. The signing never goes into
telemetry; signer reputation uses only PASSporTs Falcon verified.

You can also POST the raw SIP body with `Content-Type: application/sip`.

`source_ip` may carry a port (`203.0.113.10:5060`). Falcon strips it.
Numbers must be inside a `sip:`, `sips:`, or `tel:` URI. A bare
`user@host` is not parsed.

## HTTP response

```json
{
  "action": "reject",
  "risk_score": 90,
  "risk_band": "high",
  "sip_status": 603,
  "sip_reason": "Decline",
  "reasons": [
    {"code": "scanner_user_agent", "weight": 90, "detail": "User-Agent matches a known SIP scanner", "category": "ua"}
  ],
  "signals": {
    "verstat": "TN-Validation-Passed",
    "signer_spc": "1234",
    "signer_name": "Example Carrier LLC",
    "ip_provider": "Example Wholesale"
  },
  "headers_to_set": {
    "X-Falcon-Score": "90",
    "X-Falcon-Action": "reject",
    "X-Falcon-Reasons": "scanner_user_agent",
    "X-Falcon-Verstat": "TN-Validation-Passed",
    "X-Falcon-Signer": "1234",
    "X-Falcon-Provider": "Example Wholesale"
  },
  "switch_hints": {
    "asterisk_hangup_cause": 21,
    "freeswitch_hangup_cause": "CALL_REJECTED",
    "kamailio_reply": "603 Decline"
  }
}
```

Actions:

1. `allow` - continue the call.
2. `flag` - continue the call and attach the `X-Falcon-*` headers.
3. `challenge` - treat as a reject, or send 407 if you own that policy.
4. `reject` - drop the call.

`X-Falcon-Block` is present on a hard reject and names the source:
`denylist`, `spam_feed`, `ip_intel`, `caller_id`, or `bcid`. Send the
`Identity` header when the switch has it. Without it Falcon cannot verify
STIR/SHAKEN or name the signer.

When Business Caller ID returns a name, Falcon also sets `bcid`,
`bcid_name`, `X-Falcon-BCID`, `X-Falcon-BCID-Name`, and
`Remote-Party-ID`. Apply those headers when the switch can inject them.
Show `bcid_name` as the caller display name.

## SIP redirect listener

For a switch or SBC that cannot run a script. The switch routes the INVITE
to Falcon first, as it would to any redirect server or ENUM style policy
hop. Falcon replies and is out of the dialog.

```
FALCON_SIP_LISTEN=0.0.0.0:5060
FALCON_SIP_PEERS=203.0.113.10,198.51.100.0/24
FALCON_SIP_REDIRECT_HOST=
FALCON_SIP_TIMEOUT=2s
```

`FALCON_SIP_PEERS` lists the switch IPs and CIDRs that may send. Anything
else is dropped without a reply. A listen address that is not loopback
with an empty peer list refuses to start. SIP has no token, so the peer
list is the gate.

What comes back:

| Falcon action | SIP answer |
| --- | --- |
| `allow`, `flag` | `302 Moved Temporarily`, `Contact: <Request-URI>`, `X-Falcon-*` headers |
| `reject` | `603 Decline` (or the `sip_status` Falcon chose), `X-Falcon-*` headers |
| `challenge` | `603 Decline`. A redirect server owns no authentication |
| `OPTIONS` | `200 OK`. Use it as the health probe from the switch |

`FALCON_SIP_REDIRECT_HOST=10.0.0.5:5080` replaces the host and port in the
Contact of the 302, so the switch continues to your real egress. Empty
echoes the Request-URI. Most switches only read the 302 as "continue" and
ignore the Contact host.

Source IP: Falcon reads `X-Source-IP` from the INVITE when the switch adds
it. Otherwise it reads the hop below the switch in `Via`. Otherwise it
uses the peer address. A B2BUA sends one Via, so add `X-Source-IP` with
the remote address in its header manipulation rules.

UDP and TCP on the same port. Retransmitted INVITEs get the same final
response for 32 seconds. Falcon sends `100 Trying` at once, so a slow
STIR/SHAKEN fetch never triggers a switch retransmit storm.

Switch side, in one line each:

- Kamailio or OpenSIPS: `$du = "sip:falcon:5060"; t_relay();` and in the
  failure route on 3xx call `get_redirects()` from `uac_redirect` (or use
  the HTTP cfg below).
- Sansay VSXi, Sippy, PortaSwitch, Telinta: define Falcon as a SIP
  redirect server route and put it first.
- Ribbon, Oracle, AudioCodes, Metaswitch, Cisco CUBE: a routing policy
  that sends the INVITE to Falcon first and route-advances on 302. The
  vendor name for this differs. Reject codes pass through as they are.

Test from any host with the bundled tool:

```bash
go run ./adapters/e2e/sipsend -to falcon:5060 -from +13125550188
```

## Call bridge

The bridge is the SIP listener with `FALCON_SIP_MODE=bridge`. Falcon is a
back-to-back user agent for the calls it carries. It needs no script on
the switch.

```
FALCON_SIP_LISTEN=0.0.0.0:5060
FALCON_SIP_PEERS=203.0.113.10
FALCON_SIP_MODE=bridge
FALCON_MEDIA_IP=203.0.113.20
```

The switch needs two entries: Falcon as a carrier for outbound calls, and
Falcon as a customer so that Falcon can send each call back. Inbound DID
calls need the DID pointed at Falcon and a route in Falcon that names the
destination. The steps, a test, and a table of failures are in the main
README, under [Call bridge](../README.md#call-bridge-falcon-in-the-call).

To check that Falcon answers SIP, run this from a host in
`FALCON_SIP_PEERS`. Falcon drops requests from other addresses.

```bash
go run ./adapters/e2e/sipsend -to falcon:5060 -from +13125550199
# 503 for a clean caller, unless FALCON_BRIDGE_CARRY=all
```

## Asterisk

AGI is the default path. It uses the Python standard library only.

1. Copy `asterisk/falcon.agi` and `asterisk/falcon_hangup.agi` to
   `/var/lib/asterisk/agi-bin/` and make them executable. Asterisk logs
   `Permission denied` and continues the call when they are not.
2. Include `asterisk/extensions.conf` and point the trunk's inbound
   context at `from-trunk-falcon`. The patterns are `_[+0-9]X.`, so E.164
   destinations with a plus match.
3. Allowed calls continue to `falcon-allowed-inbound`. Define that context,
   or change the `Goto` to your own inbound context. Never use
   `from-internal` or any context that can dial out. An outside caller sent
   there gets internal dialing rights and can place toll calls.
4. Set `FALCON_URL` and `FALCON_TOKEN` in the Asterisk environment
   (`/etc/default/asterisk` or the systemd unit). A channel variable with
   the same name wins, so one Asterisk can screen for several Falcon
   installs: put `set_var=FALCON_URL=...` and `set_var=FALCON_TOKEN=...` on
   each PJSIP endpoint.

The context pushes a hangup handler before the AGI. The handler runs
`falcon_hangup.agi`, which reports how the call ended. It runs in every
context the call reaches. An `h` extension does not.

FreePBX, Issabel, VitalPBX, and PBX in a Flash: append
`asterisk/extensions_freepbx.conf` to `extensions_custom.conf` and point
the trunk's inbound context at `from-trunk-falcon`. Allowed calls continue
to `from-pstn`, so inbound routes work as before. The AGI reads
`FALCON_URL` and `FALCON_TOKEN` from the environment. If setting the
Asterisk environment is awkward, uncomment the two `Set` lines in the file
and paste the same token Falcon runs with. Wazo: use
`asterisk/extensions.conf` in a custom dialplan file and set the `Goto` to
your inbound context.

The ARI app is `asterisk/falcon_ari.py`. Install `websocket-client` from
`asterisk/requirements-ari.txt`. Set `FALCON_ARI_CONTEXT` to your inbound
context (`from-pstn` on FreePBX). The app does not start without it.
Point `Stasis(falcon,falcon-allowed-inbound,${EXTEN},1)` at it. A first
Stasis argument overrides `FALCON_ARI_CONTEXT` for that call. The same
rule applies to both: never `from-internal`. The app refuses the
FreePBX internal contexts.

The app ends when Asterisk stops, so let systemd or another supervisor
start it again. While it is not running, the `Goto` after `Stasis` in
`asterisk/extensions.conf` continues new calls without a screen.

### Upgrade from an earlier example

If you copied `extensions.conf` or the ARI example before this change,
make these edits:

1. Change the context that allowed calls continue to. Use your inbound
   context: `from-pstn` on FreePBX, or the context that routes your DIDs
   on plain Asterisk. Do this in the `Goto` and in the first `Stasis`
   argument.
2. Replace `exten => h,1,AGI(falcon_hangup.agi)` with the hangup handler:
   add `Set(CHANNEL(hangup_handler_push)=falcon-hangup,s,1)` before
   `AGI(falcon.agi)` and add the `[falcon-hangup]` context from
   `asterisk/extensions.conf`.
3. ARI only: replace the `Hangup()` after `Stasis` with a `Goto` to the
   same inbound context. With `Hangup()`, Asterisk rejects every call while
   the app is not running.

## FreeSWITCH

1. `load mod_curl` in `modules.conf.xml`.
2. Copy `freeswitch/falcon.lua` and `freeswitch/falcon_hangup.lua` to the
   scripts directory.
3. Include `freeswitch/dialplan.xml` in the inbound dialplan.
4. Set `FALCON_URL` and `FALCON_TOKEN` in the FreeSWITCH environment.

The script hangs up when the action is `reject` or `challenge`.
FusionPBX: add a dialplan entry with `lua falcon.lua` as the first action
of the inbound route.

FreeSWITCH does not route a call to `urn:service:sos` by that address. It looks
up the user of `To`, and when `To` has the service address too, the caller's own
number. If you take such calls, put a rule for them in front of the others, with
`lua falcon.lua` as its first action:

```xml
<condition field="${sip_req_uri}" expression="(?i)^nobody@service:sos(\.[a-z0-9-]+)*$"/>
<condition field="${sip_to_uri}" expression="(?i)^nobody@service:sos(\.[a-z0-9-]+)*$">
```

Keep both conditions. With a number in `To`, Falcon compares the signature with
that number, so the rule must not take such a call. With `911` or `112` in `To`,
FreeSWITCH calls that number, and your rule for it takes the call.

## Kamailio

1. Load `http_client.so` and `jansson.so`.
2. Define `FALCON_URL` and `FALCON_TOKEN`, then import `kamailio/falcon.cfg`.
3. Call `route(FALCON_SCREEN)` from `request_route` on INVITE.

```
#!define FALCON_URL "http://127.0.0.1:8090/v1/screen"
#!define FALCON_TOKEN "replace-me"
import_file "falcon.cfg"
```

The screen holds a worker for up to 2 s. On a busy proxy use
`kamailio/falcon_async.cfg` instead: load `tm.so`, `http_async_client.so`,
and `jansson.so`, import the async file, and define `route[FALCON_CONTINUE]`
with what you did after the screen. The transaction is suspended while
Falcon answers and workers keep serving other calls. Reply with `t_reply()`
and relay with `t_relay()` inside it.

## OpenSIPS

1. Load `cfgutils.so`, `sl.so`, `sipmsgops.so`, `rest_client.so`, and
   `json.so`.
2. Set the two shared variables, then include `opensips/falcon.cfg`.
3. Call `route(falcon_screen);` from the main route on INVITE.

```
modparam("cfgutils", "shvset", "falcon_url=s:http://127.0.0.1:8090/v1/screen")
modparam("cfgutils", "shvset", "falcon_token=s:replace-me")
include_file "falcon.cfg"
```

On a busy proxy include `opensips/falcon_async.cfg` instead, load `tm.so`
as well, and define `route[falcon_continue]` with what you did after the
screen. `rest_post()` runs inside `async()`, so the worker is free while
Falcon answers.

## Carrier profile

Falcon's default scoring is tuned for an inbound trunk into a PBX, where
one IP sending 30 calls a minute is a scanner. On a class 4 or wholesale
ingress that is one normal customer. With the defaults, a call center CLI
that reaches 30 numbers in an hour scores `challenge`, and the adapters
turn `challenge` into a 603. Run every carrier ingress with:

```
FALCON_PROFILE=carrier
```

The profile turns the per-IP and per-CLI velocity rules off and raises the
challenge and reject thresholds above the score cap. Scores can only flag.
Hard blocks still reject: an operator deny rule, a spam feed hit, an IP
intel `block` row, and a caller id a registered customer does not own. Each
variable the profile sets can still be overridden by name. In monitor mode
the Calls page shows what the lower threshold would have stopped before you
lower it.

## Telnyx

Two ways in. A Call Control application sends webhooks, and
`telnyx/falcon.js` screens them. A SIP connection (IP, credential, or FQDN)
sends the INVITE to your own switch, and that switch's adapter screens it
with no Telnyx code. The SIP connection gives Falcon the full request,
including the Identity header, so Falcon verifies STIR/SHAKEN itself.

### Call Control

The adapter is a Node module with no dependencies that runs in the webhook
handler you already have. Telnyx calls your handler, and only your handler
calls Falcon. Keep Falcon on the same host or a private network.

1. Copy `telnyx/falcon.js` next to your handler. Set `FALCON_URL`,
   `FALCON_TOKEN`, `TELNYX_API_KEY`, and `TELNYX_PUBLIC_KEY` (Portal > Keys
   & Credentials > Public Key), or pass them to `create()`.
2. Read the webhook body as raw text, verify it, acknowledge, then handle:

   ```js
   const falcon = require('./falcon').create();

   app.post('/telnyx', express.text({ type: '*/*' }), async (req, res) => {
     let event;
     try {
       event = falcon.verify(req.body, req.headers);
     } catch (e) {
       return res.sendStatus(400);
     }
     res.sendStatus(200);
     const out = await falcon.handle(event);
     if (out.rejected || out.duplicate) return;
     // your answer, transfer, or gather logic
   });
   ```

   Telnyx parks the call until your first command, so screening after the
   acknowledgement delays nothing. On `call.initiated` the adapter screens
   the call; on `call.answered` and `call.hangup` it reports the outcome to
   `/v1/outcome`. The leg id (`call_leg_id`) is the Call-ID in Falcon.
3. Run Falcon with `FALCON_PROFILE=carrier`. A webhook does not carry the
   caller's address, see below.
4. Leave `FALCON_TELNYX_MODE` at `monitor`. The adapter rejects nothing.
   After a week, set it to `enforce`. Only hard blocks reject, with the
   `reject` command (`CALL_REJECTED`), before the call is answered.
   `FALCON_HARD_BLOCKS_ONLY=false` also rejects on the score. The carrier
   profile only flags on a score, so this needs lower thresholds. Set them
   after the Calls page shows they fit your traffic.

   `FALCON_TELNYX_MODE` belongs to the adapter. Falcon's own `FALCON_MODE`
   is separate and defaults to `enforce`. In monitor mode Falcon answers
   allow, so a call is rejected only when both are `enforce`.
5. Outbound: set `client_state` on Dial to name the customer placing the
   call, and pass `customerFor` to `create()` to read it. It gets the
   payload and the decoded `client_state`:

   ```js
   // Dial with client_state: Buffer.from('{"customer":"acme"}').toString('base64')
   const falcon = require('./falcon').create({
     customerFor: (payload, state) => (state ? JSON.parse(state).customer : ''),
   });
   ```

   The adapter hangs up a caller id that customer does not own. A leg with
   no customer is not screened. On Transfer, set `target_leg_client_state`
   if the new leg should be screened.
6. Enable "SHAKEN/STIR" on the application. Falcon cannot verify it from a
   webhook, but Telnyx's attestation and call screening result are returned
   in `out.telnyx` for your logs.

A webhook carries no User-Agent, Identity header, or SDP, so every call
starts at 25 points (`missing_user_agent`, `missing_identity`). Lists, the
spam feed, the customer caller id check, honeypots, and the behaviour rules
all apply.

A webhook carries no source IP either. Falcon then uses the address of your
webhook server as the source of every call, which has three effects:

- All calls share one velocity count. On the default profile that adds
  `source_invite_flood` and `source_dest_scan` to normal traffic. The
  carrier profile turns those rules off.
- IP intel looks up your server, not the caller. If your table has a
  `block` row for that address, every call is a hard block.
- An allow or deny rule for that address applies to every call. Do not add
  one.

Telnyx can deliver a webhook more than once or out of order. The adapter
screens a leg once. A repeat returns `out.duplicate`, with `out.rejected`
from the first delivery, so your handler can stop. An answer or a hangup
that arrives early still counts in the outcome. With more than one process
behind the webhook URL, pass a shared `store` with async `get(key)` and
`set(key, value, ttlSeconds)`. Two processes that get the same webhook at
the same moment can still both screen it.

### SIP connection

Point the connection at your Asterisk, FreeSWITCH, Kamailio, or OpenSIPS
and install that switch's adapter as above. On the connection's inbound
settings:

1. Enable SHAKEN/STIR (`shaken_stir_enabled`). It is off by default, and
   without it Telnyx does not forward the Identity header and every call
   scores `missing_identity`.
2. Set the ANI number format (`ani_number_format`) to `+E.164`. The default,
   `E.164-national`, can present domestic callers without the country code.
   Deny rules written in E.164 then miss them, and a correctly signed call
   scores `shaken_orig_mismatch` because the PASSporT carries the full
   number.

Run Falcon with `FALCON_PROFILE=carrier` on a busy connection. Every INVITE
comes from a few Telnyx signaling IPs, so the per-IP velocity rules of the
default profile fire on normal traffic. Do not add those IPs as allow rules;
an allow rule ends scoring and nothing from the connection would be screened.
IP intel and the fingerprint name Telnyx's edge, not the caller. Lists,
STIR/SHAKEN, the spam feed, honeypots, the behaviour rules, and voice
sampling work as on any trunk. Mark outbound calls with `falcon_direction`
and `falcon_customer` as usual.

## curl

```bash
curl -sS -X POST http://127.0.0.1:8090/v1/screen \
  -H 'Content-Type: application/json' \
  -H "X-Falcon-Token: $FALCON_TOKEN" \
  -d '{"switch":"curl","source_ip":"198.51.100.20","raw_sip":"INVITE sip:+15551212@ex SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20;branch=z9hG4bK1\r\nFrom: <sip:+14155550100@ex>;tag=1\r\nTo: <sip:+15551212@ex>\r\nCall-ID: demo\r\nUser-Agent: friendly-scanner\r\nMax-Forwards: 70\r\n\r\n"}'
```

## Test everything

```bash
bash adapters/e2e/run.sh
ASTERISK_E2E=1 FREESWITCH_IMAGE=safarov/freeswitch:latest \
  KAMAILIO_IMAGE=kamailio/kamailio-ci:5.5.2 OPENSIPS_IMAGE=opensips/opensips:3.6 \
  bash adapters/e2e/run.sh
```

The script starts two Falcons with a token and one deny rule: one with the
redirect listener and one with the call bridge. It drives both SIP
listeners, the AGI, the Lua script, and the Telnyx webhook adapter, and
with Docker a real Asterisk, a
real FreeSWITCH, a real Kamailio (sync and async), and a real OpenSIPS
(sync and async). Each adapter must reject the denied number and pass the
clean one, and must send the token. The bridge must answer `603` and
`503`. Works on Linux and on Docker Desktop for macOS.

The bridge itself has end-to-end tests in `internal/bridge` with a SIP
switch, a far end, and real RTP: hangups on both sides, cancel, timeouts,
the loop guard, vendor routes, recordings, and the FAS guard.
