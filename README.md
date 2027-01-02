<p align="center">
  <img src="images/hero.webp" alt="CallerAPI Falcon" width="100%">
</p>

# CallerAPI Falcon

Falcon is a SIP risk engine that runs next to your switch. It reads each
INVITE, verifies STIR/SHAKEN, names the provider behind the source IP, applies
your allow and deny rules, scores the request, and returns an action. By
default the switch keeps signaling and media, and Falcon never sits in the
call.

In bridge mode Falcon is also a carrier on your switch. It fails clean calls
back before any answer, so the switch routes them to the next vendor. It
carries the suspicious calls, records both sides, and catches false answer
supervision (FAS).

One binary. One SQLite file. Falcon works without an external service.
Optional redacted telemetry is on by default. `FALCON_SHARE=false` turns it
off. A laptop and a fleet of a thousand nodes run the same build with the
same configuration.

Installs that share redacted telemetry get the network back for free: a
reputation score for every signer and dialer tool that any install saw, and
the FCC standing of every provider. See
[Share and get](#share-and-get-the-network-is-free).

## What you get

1. **STIR/SHAKEN verification.** Falcon fetches the signing certificate,
   verifies the ES256 signature, chains it to the STI-PA list of trusted
   CAs, checks the STI-PA CRL, checks freshness and the orig and dest claims,
   and reads the signer's Service Provider Code from the certificate. The SPC
   is the provider that attested the call. It is on every event and in the
   `X-Falcon-Signer` header.
2. **Telecom IP intel.** A CSV of CIDR blocks names the provider behind every
   source IP and carries a risk. Bring your own table or connect the hosted
   CallerAPI table.
3. **Lists.** Allow and deny by calling number, source IP or CIDR, and signer
   SPC. Deny is a hard reject. Allow ends scoring. Rules can expire.
4. **A local score** from SIP header shape, User-Agent, velocity, and the
   signals above. An action: `allow`, `flag`, `challenge`, or `reject`, with
   the reasons.
5. **A dashboard** on the same process. The Overview answers three questions:
   is Falcon protecting the switch, what did it stop, and what needs you.
   Every item on it has the one action that settles it. No build step, no
   external fonts or scripts.
6. **A call bridge.** Falcon carries suspicious calls, records the caller and
   the callee on separate channels, and fails clean calls back to the switch.
7. **A FAS guard.** On bridged calls Falcon hears ringback, busy tones,
   intercepts, and silence after a vendor answers. It can hold the answer
   until a person speaks.
8. **Recordings you can play** with a transcript split by speaker.
9. **An operator API**: an overview, filtered events with cursors, stats,
   parties, rules, server-sent events, CSV export, `/metrics` for Prometheus.
10. **Optional paid connections** to CallerAPI: the spam database feed and
    the live reputation lookup.
11. **Business Caller ID.** On by default when a CallerAPI key is set. Falcon
    verifies each INVITE for free. A spoofed registered brand is a hard
    reject. A verified name is put in `X-Falcon-BCID-Name` and
    `Remote-Party-ID` when the switch can set those headers.
12. **An FCC autopilot.** List the carriers that send you calls. Every 6 hours
    Falcon checks each one against the Robocall Mitigation Database and FCC
    orders. An upstream you may no longer take calls from gets an alert, or a
    deny rule when you turn on enforcement.
13. **Traceback answers in minutes.** Enter the calling number, the called
    number, and the time. Falcon finds the call, names the upstream, writes
    the answer, and shows the 24-hour clock.
14. **The network, free.** Installs that share get the network reputation
    feed and the FCC list at no cost. See
    [Share and get](#share-and-get-the-network-is-free).

## Share and get: the network is free

Every Falcon that shares is a sensor on a different network. Together they
see a bad signer or a new dialer tool on calls that never
reached you. Your install gets that back for free.

| You get | Local only | Sharing (the default) | With a CallerAPI key |
| --- | --- | --- | --- |
| Screening, STIR/SHAKEN, lists, dashboard, bridge, FAS guard, traceback | Yes | Yes | Yes |
| Network reputation: a score for every signer and dialer tool, from the installs that share | No | Yes | Yes |
| FCC carrier check: the FCC standing of your upstream carriers | No | Yes | Yes |
| Business Caller ID verification | No | No | Yes, free |
| Spam database feed, live reputation, voice AI | No | No | Paid add-ons |

What it costs you:

- **Nothing on the call path.** Telemetry leaves after the decision, in the
  background. A slow or absent CallerAPI never slows a call.
- **No called numbers in telemetry.** Telemetry never carries the called
  number, recordings, transcripts, the PASSporT, or the SDP. Most clean
  calls leave as a count in an hourly total, not as a record. Other
  outbound requests are listed in `SECURITY.md`, "What leaves the host".
- **One day.** CallerAPI serves the feed and the FCC list after one day of
  sharing and 100 events. A CallerAPI key unlocks both at once, with or
  without sharing.

What it is worth:

- The signer scores are the CallerAPI signer reputation API, a paid product
  for companies that do not run Falcon. A sharing install gets the same data
  inside the engine.
- The FCC carrier check compares your upstream carriers with the FCC list
  every 6 hours. It runs in monitor mode by default: it alerts and adds no
  rules. `FALCON_FCC_MODE=enforce` adds deny rules.
- Each install makes every score sharper for the others. The more installs
  share, the fewer calls a campaign gets through before the network names it.

How the network stays honest:

- **Reporters, not installs.** All installs on one CallerAPI account count
  as one reporter. An install without an account counts after 7 days, and
  all such installs on one /24 count as one. An install on a key counts
  from its first call.
- **The middle opinion wins.** A signer or tool score is the median of the
  reporters' own rates. A minority of reporters can not move it, whatever
  volume they claim.
- **Two accounts for a hard block.** A signer score high enough to block in
  enforce mode needs two CallerAPI accounts that agree.
- **Two reporters for a spam listing.** Telemetry adds a number to the
  CallerAPI spam database only when two reporters saw it, and one of them
  is on an account. Your deny list never lists a number for anyone else. A
  number of a customer that your Falcon scored as bad needs two reporters too.
  It must also have called 25 different numbers in one hour, with at most half
  of its calls answered and short talks.

`FALCON_SHARE=false` turns sharing off. Telemetry stops, and the engine
still screens on its own.

## Telemetry: on by default, called party redacted

Falcon shares redacted screening events with CallerAPI. This is on by
default. Every install that shares makes detection better for every other
install, and it is how a free engine stays maintained. Telemetry never
carries the called number. `FALCON_SHARE=false` turns it off.

A call with a signal travels as an event, every 30 seconds, in posts of up to
100 events and 4 MB. A signal is a decision other than allow, a call to a
trap number, a failed verification, or a voice category. An event carries:

| Field | Sent |
| --- | --- |
| Decision, score, reasons | Yes |
| Calling number (the party being scored) | Yes |
| Source IP, User-Agent, Call-ID, switch label | Yes |
| Signer SPC and name, verification result | Yes |
| SIP request line and headers | Yes, after redaction below |
| Install id, Falcon version | Yes |

A clean inbound call travels as a count. Once an hour Falcon sends the
clean calls of the hour before, per verified signer, per sending tool, per
calling number with 3 or more calls, and for the whole install: calls,
verified calls, answered calls, and talk time. A calling number also gets
the count of different numbers it called in 24 hours. The called numbers
stay here.

One clean call in 20 also travels as a full event, for header
analytics (`FALCON_SHARE_CLEAN_EVERY`, 0 sends none). A clean outbound
call is never sent, and neither is a caller that shows the called number.

When Falcon scores your customers (see [Score your customers](#score-your-customers-with-no-call-delay))
and one is at `act`, or at `review` for five minutes with calls, its bad
calling numbers travel in hourly counts too. A number is bad when it called
about 25 different numbers in one hour, at most half of its calls were
answered, and those lasted 30 seconds or less on average. Falcon looks at the
last six hours of the number together. After a number went out once, its later
hours go out too, so that good calls can speak for it.

A count holds the number, the hour, its calls, how many of them ended, were
answered, and came from such a customer, the talk time, how many different
numbers it called, and the time of the first and the last call. The name of
the customer, its score, and the called numbers stay here. The counts are kept
in memory and not in your local database. Never part of them are:

- a number whose own calls are good, also when the customer is bad,
- a caller ID that equals the called number or stands next to it, because it
  is made up and belongs to a stranger,
- a number that is on the spam list or your deny rules,
- a number that does not start with a plus or `00` and its country code, and a
  North American number that can not exist,
- the numbers of a STIR/SHAKEN `origid` that is not bad itself, once it has
  200 calls in the hour,
- the numbers of a customer at `watch` or `ok`,
- the caller of a call to a number of a customer you saved with `dids`, unless
  a customer of yours made the call.

A carrier that brings calls to your numbers is scored like a customer. Save the
numbers of your customers, and Falcon knows which calls came in. Without them, a
number that robocalls you through that carrier is reported too.

Ten digits can be a number in the US, in Mexico, or in India. So a switch that
sends no country code reports no numbers this way.

What is never sent:

| Field | What happens |
| --- | --- |
| Called number (your subscriber) | Replaced with `REDACTED` in the `to` field, the Request-URI, `To`, `P-Called-Party-ID`, and every other header, the Call-ID, and reason text |
| Called display name | Removed with the header |
| Forwarding numbers (`Diversion`, `History-Info`, `Referred-By`) | Replaced with `REDACTED` |
| PASSporT (`Identity` header) | Removed. It carries the called number in its `dest` claim. The verification result is sent instead |
| SDP body | Dropped. It carries media addresses and SRTP keys |
| Recordings and transcripts | Never in telemetry. Only the voice category and score travel |
| Name or account ID of your customer | Replaced in the reason text and in `X-Falcon-Customer`. A keyed hash (`customer_hmac`) is sent instead |
| `Authorization`, `Proxy-Authorization` | Replaced with `REDACTED`. They carry the account of a phone and a hash of its password |
| Calling number when it equals the called number | Replaced with `REDACTED` and marked `from_equals_to` |

A keyed hash of the called number (`to_hmac`) travels instead of the number.
The key is a random secret created on this install and never sent, so
CallerAPI can count how many of your subscribers one campaign reached
without learning who they are, and cannot join it across installs.

Falcon logs the telemetry state on every boot. Settings shows the same
state and the fields that never leave the host. Every shared event is also
in your local database, so you can audit what left.

To opt out, set this and restart:

```
FALCON_SHARE=false
```

The calls that Falcon takes with sharing off stay out of telemetry for good,
also after you turn sharing on again. They do not go out as events and are not
in the hourly counts. Calls that still waited when you turned sharing off are
not sent later either. The hourly counts begin again with the next full hour.
In the first hour the event of a new call can still tell something about these
calls. A new call is scored with what its caller did in the last hour, and a
reason in its event can say how many numbers that caller reached, that it dialed
numbers in a row, how many trap numbers it dialed, how many of its calls were
answered, and how long they were.

The environment is the only switch. The dashboard shows the state and
cannot change it, so a change of the setting is always a change of the
deployment. Demo mode never shares, because its calls are synthetic.

An event on a bridged call waits until the call ends, so the FAS verdict
travels with it. A recorded call waits three more minutes for the voice
verdict.

Each event carries its local event id. CallerAPI stores an event once per
install and id, so a batch sent again after a timeout is not counted twice.
When CallerAPI answers with `Retry-After`, Falcon waits that long. After
other failures the wait doubles from 30 seconds up to 15 minutes. Events
wait in the local database until they are sent.

If you screen or score outbound calls, the calling number is your customer's.
Falcon sends one only when a call has a signal, or when the customer is at
`review` or `act` and the calls of the number are bad too. If your contracts do
not allow that, run that switch with `FALCON_SHARE=false`.

Set `CALLERAPI_API_KEY` to have your account credited for the contribution.
Without a key the install is anonymous.

Every install signs its telemetry with an Ed25519 key created on first boot
and kept in the local database. CallerAPI binds the install id to that key
on first sight and refuses a later post with another key. The private key
never leaves the host.

## Network reputation: the return leg

Installs that share get back what the whole network has seen. Once an hour
Falcon fetches a feed with a score per signer (STIR/SHAKEN Service Provider
Code) and per sending tool (SIP fingerprint, see below), built from every
sharing install over the last 7 days. CallerAPI serves the feed to installs
that have shared for at least a day, or that carry a key.

A score is a rate of failed verifications, rejects, and spam database hits,
capped by evidence: one install behind it caps at 50, two at 70, five with
a few hundred calls can reach 100. Threats, Signers shows it in the
`Network score` column.

By default the feed is corroboration. A signer or tool with a score of 70
or more across at least 3 installs adds weight to the local score and can
lift a call to flag or challenge, never to reject on its own. Set
`FALCON_REPUTATION_ENFORCE=true` and a signer with a score of 90 or more
across at least 5 installs is a hard reject with `X-Falcon-Block:
network_signer`. `FALCON_REPUTATION=false` turns the feed off.

The same data is sold as the CallerAPI signer reputation API
(`GET /api/signer-reputation/{spc}`) to carriers and analytics vendors that
do not run Falcon. Sharing installs get it free, inside the engine.

## SIP fingerprints

Falcon hashes the habits of the software that sent each INVITE: header
order, the `Allow`, `Supported`, and `User-Agent` values, the shape of the
Call-ID and tags, the transport, and the SDP codec order and attributes.
Never a number, an address, a port, a key, or a time. The result is a 16
character `fingerprint` on every event, searchable in Calls and grouped
in `/v1/parties?by=fingerprint`.

A fingerprint names a tool, not a party, and a common tool is shared by
good and bad traffic alike. That is why the feed scores it by what the
network saw from it and why it is corroboration, never a verdict on its
own. Where it earns its keep: a scam operation rotates numbers weekly and
signers rarely, but it almost never rotates its dialer. New numbers from a
tool the network already scored badly arrive pre-flagged.

## Outbound: caller id checks for your own customers

Outbound screening checks the calls your own customers send. Falcon
compares each caller id with the numbers registered for that customer,
labels every call with the customer, and alerts on reject rates.

Register each customer and the numbers it may present:

```
curl -X PUT -H 'X-Falcon-Token: ...' -H 'Content-Type: application/json' \
  -d '{"id":"acme","name":"Acme Dialer","dids":["+13125550100","+1312555*"]}' \
  http://127.0.0.1:8090/v1/customers
```

Falcon does not add a country code. Step 5 of
[Outbound calls](#outbound-calls) says how to write each number.

Mark outbound calls with `direction: "outbound"` and `customer: "acme"`
(or the `X-Direction` and `X-Customer` headers on a raw SIP post; the
adapters read `falcon_direction` and `falcon_customer` channel variables).
Then:

- A caller id outside the customer's list is a hard reject
  (`caller_id_not_owned`, SIP 603, `X-Falcon-Block: caller_id`) and the
  webhook fires at once with `customer_id`, `calling_number`, the
  customer's numbers, and `suggested_action`.
- For a hidden caller ID, Falcon checks the number in
  `P-Asserted-Identity`. If that header names no caller, Falcon checks the one
  in `Remote-Party-ID`. The adapters for Kamailio, OpenSIPS, FreeSWITCH and
  Asterisk ARI send that header only when the call has no
  `P-Asserted-Identity`. Without a number in one of them, Falcon rejects the
  call. A `From` with a host and no user part, such as `<sip:10.0.0.5>`, is a
  hidden caller ID too. Falcon takes the word of the switch for both headers.
  If your switch removes `P-Asserted-Identity` from peers you do not trust,
  make it remove `Remote-Party-ID` from them too.
- Every call from the customer carries the account label, so Calls,
  alerts, and the traceback pack can be filtered by customer.
- The alert watcher pages when a customer's reject rate crosses
  `alert_customer_reject_pct` (default 30% over 50 calls in 15 minutes).

Report how calls end and Falcon scores behaviour too:

```
curl -X POST -H 'X-Falcon-Token: ...' -H 'Content-Type: application/json' \
  -d '{"call_id":"abc@10.0.0.5","answered":true,"duration_s":7,"hangup_cause":"NORMAL_CLEARING"}' \
  http://127.0.0.1:8090/v1/outcome
```

The Asterisk AGI script and the FreeSWITCH adapter do this from the hangup hook.
The Asterisk ARI app does not. The
Kamailio and OpenSIPS files show an optional hook in their comments. With
outcomes, every screen sees the calling number's last hour: `caller_fanout` (30 different numbers,
`FALCON_FANOUT_PER_HOUR`), `sequential_dialing` (5 consecutive numbers,
`FALCON_SEQUENTIAL_N`), `caller_low_asr` (20 completed calls, at most 20%
answered), `caller_short_calls` (10 answered, at most 12 seconds on
average), and `caller_hits_honeypots` (calls to trap numbers, below).
They run on your own switch. A hidden caller ID gets none of these five,
because `From` does not name the caller. When a number has 1,000 calls or more in
the hour, Falcon counts them every 10 seconds or less often, not for each call.

The webhook payload a platform can act on without parsing prose:

```json
{"text": "[falcon critical] Customer acme presented a caller id it does not own\n...",
 "falcon": {"key": "spoof:acme", "severity": "critical", "title": "...", "detail": "...",
   "install_id": "...", "version": "...", "at": "...",
   "data": {"kind": "outbound_spoof", "customer_id": "acme", "calling_number": "+18005551234",
            "customer_dids": ["+13125550100", "+1312555*"], "source_ip": "10.0.0.5",
            "call_id": "...", "event_id": 4471, "suggested_action": "suspend_outbound_and_review"}}}
```

`kind` is one of `outbound_spoof`, `customer_reject_rate`,
`repeat_recording`, `voice_scam`, `customer_risk`. The platform unassigns the DID or
suspends outbound for the account and opens a case; Falcon has already
kept the evidence.

## Score your customers with no call delay

A carrier does not lose its routes over one bad number. It loses them over one
bad customer. Falcon scores every customer from 0 to 100 over the last hour,
with the reasons in plain words, and it does that from copies. The switch
never waits for an answer from Falcon, and a stopped Falcon changes nothing.

Pick one of three ways to give Falcon the calls:

1. **A file.** `falcon cdr calls.csv` reads call records, prints the customers
   worst first, and ends. It opens no connection. Start here: it needs no
   change on the switch.
2. **Finished calls over HTTP.** Post them in batches to `POST /v1/calls`.
3. **A copy of the SIP.** The switch, or a capture agent on a mirror port,
   sends HEP version 3 to Falcon over UDP. This one sees the most.

```
falcon cdr -map customer=Account -map seconds=Billed calls.csv

SCORE  ACTION    CUSTOMER                                CALLS ANSWERED   CALLERS
100    act       Redline Telecom                         27119      56%      4418
       Judged on the 2600 of 27119 calls that show a caller ID next to the called number:
       100% of calls show a caller ID from the same exchange as the person called, and almost none become a conversation
       about 2600 caller IDs for 2600 calls, and answered calls last 14 seconds on average
       20% of the called numbers do not exist
       56% of answered calls end within 6 seconds
       100% of the longer calls last about 27 seconds, like a recording
       5.1% of calls were refused by another network's spam analytics
```

Falcon knows the usual headings. Name any other with `-map`. The fields are
`customer`, `from`, `to`, `start`, `seconds`, `code`, `reason`, and `origid`.
Export the failed attempts too. Without them Falcon can not see the called
numbers that do not exist or the calls that other networks refused. When a
file has a billed length and a whole length, Falcon reads the billed one. Ten
digits with no plus are read as a North American number.

A batch of finished calls is a JSON array, up to 16 MB. `customer` and `to`
are required. `seconds` is the time after the answer, 0 for a failed call:

```
curl -X POST -H 'X-Falcon-Token: ...' -H 'Content-Type: application/json' \
  http://127.0.0.1:8090/v1/calls -d '[
  {"customer": "acme", "from": "+16465550100", "to": "+14155550123",
   "ended_at": "2026-12-22T10:00:00Z", "seconds": 0,
   "sip_code": 603, "sip_reason": "Network Blocked", "origid": ""}]'
```

`sip_reason` is the text of the answer or its `Reason` header. Falcon counts
`Network Blocked` and `v=analytics` as a refusal by analytics.

The answer counts the calls as `taken` and `skipped`. The score looks at the
last hour in steps of ten minutes, so a call that ended more than 50 minutes
ago can be skipped. Score older calls with `falcon cdr`.

For a copy of the SIP:

```
FALCON_PASSIVE_LISTEN=10.0.0.5:9060
FALCON_PASSIVE_SWITCH=198.51.100.1      # the switch, one or more addresses
FALCON_PASSIVE_PEERS=10.0.0.1           # who may send the copy
```

On Kamailio the copy is its own `siptrace` module, loaded after `tm`:

```
modparam("siptrace", "duplicate_uri", "sip:10.0.0.5:9060")
modparam("siptrace", "hep_mode_on", 1)
modparam("siptrace", "hep_version", 3)
modparam("siptrace", "trace_to_database", 0)
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "trace_mode", 1)
```

What the copy costs depends on who makes it. A capture agent on a mirror port
costs the switch nothing. Kamailio makes the copy itself, and in our test at
200 calls a second that added about 1 ms to the median call setup, with
Falcon running or stopped. One CPU core of Falcon kept up with 4,000 calls a
second. The Linux default for the receive buffer is small, and at that rate a
few packets in a thousand were lost, up to 2 in 100 in one run. Raise it on
the Falcon host:

```
sysctl -w net.core.rmem_max=16777216
```

In a copy of the SIP a customer is the address the call came from. When
customers share an address, or one customer has many, post the finished calls
with a name. When a customer is a carrier itself, a signed call also counts for
its STIR/SHAKEN `origid`, so one bad customer of your customer has its own
score. Falcon follows about 5,000 customers and origids at a time. Past that,
the ones with the fewest calls make room.

**What the score looks at.** Four kinds of evidence, each with a limit, so no
single habit makes a customer bad:

| Kind | Signals |
| --- | --- |
| Identity | Caller IDs next to the called number, caller IDs that can not exist, many caller IDs nobody talks to |
| Dialing | Called numbers that do not exist, numbers called in sequence, your trap numbers |
| Reaction | Answered calls of 6 seconds or less, calls that all last the same time, few answers |
| Evidence | Refusals by other networks, caller IDs on the spam list or your deny rules |

The refusals matter most. Since 25 March 2026 a US network that blocks a call
on analytics must answer SIP 603 `Network Blocked`, and every network on the
way back must pass it on (47 CFR 64.1200(k)(9)). Falcon counts them per
customer. You see what the large carriers think of each customer before a
traceback arrives.

| Score | Level | Do |
| --- | --- | --- |
| 70 and up | `act` | Limit or stop the customer, then review |
| 45 to 69 | `review` | Look at it today |
| 25 to 44 | `watch` | Look at it this week |

A big customer can hide a small campaign, so calls next to the called number,
calls to numbers next to each other, and calls from listed numbers are also
scored on their own.
The customer gets the score of its worst part.

Card terminals and alarm panels call the same few numbers all day, and those can
be next to each other or in their own exchange. A dialer needs many numbers. So
Falcon scores the first two of these parts twice: with all of their calls, and
without the fifth and later calls to one number in an hour. The lower score
counts. A file also gets a score for all of its hours together. For that one it
is the fifth and later calls to one number in the whole file.

`act` and `review` need at least two kinds of evidence. They fire the
`customer_risk` webhook and show on the Overview. Falcon never blocks a
customer from this score. A customer needs 200 calls in the hour to get one.

A call counts when it ends. So right after Falcon starts, or after a customer
does, Falcon knows mostly the short calls. A live `review` therefore waits until
the calls are seven minutes old on average, which is about 14 minutes of steady
traffic. `act` waits until they are two minutes old. Until then the customer
shows as `watch`. Calls that are scored on their own wait the same way, so a
campaign that a customer starts later can take as long.

**Limits.** A careful caller with few calls and a real number looks like a
small office, and rented numbers mixed into a lot of good traffic look like a
phone company. Only outside evidence finds those: the spam list, refusals, or
an `origid`. Every address that sends you calls gets a score, also a carrier
that delivers calls to your numbers. Calls that reach a block of numbers in no
order got at most 6 of the 35 points for numbers in sequence in our tests, but
many short calls can still bring that carrier to `watch` or `review`. Save the
numbers of your customers with `dids`, and [telemetry](#telemetry-on-by-default-called-party-redacted)
leaves out the callers that a carrier brought to them.

Some dialers keep their numbers out of sequence. One that shuffles its list or
calls every second number gets no points for the sequence. One that walks a
hundred ranges at once can lose some or all of them. So can one that goes to a
new range after fewer than 200 numbers in a row, or calls the same 200 numbers
ten times an hour. When you post finished calls, Falcon does not know when they
started. Then a dialer can lose points above 10,000 calls an hour in one range,
and above 5,000 when the times are cut to the minute. With one time for a whole
batch it can lose them at any rate, so give each call its own `ended_at`. A
dialer that knows these rules can also stay below them with its caller IDs: from
the exchange next door, on several calls each, or hidden.

A campaign inside a big customer is found by its called numbers only when it
calls about 50 different ones in an hour. One that calls fewer than 100 again
and again can drop out of the score for a part of each later hour. A flood of
calls to a few numbers stays unseen there, also with caller IDs next to them. A
customer that makes no other calls can then show `ok` too, if almost nobody
answers. Good calls of the same kind can also hide a campaign. Caller IDs next
to the called number stay unseen when the customer makes about as many calls
inside its own exchange, and a walk when people call that range much more often
than the dialer does.

Machines that call about 50 or more lines next to each other or in their own
exchange can still show `review`, and so can 30 lines in their own exchange when
people call there too. The same goes for a customer whose card terminals or alarm
panels make half of its calls, or a third when they call many lines in their own
exchange.

Some good calls are in sequence. A company that alerts all its own desk phones
in order can show `review`, and so can a switch that rings a few hundred lines
in turn. In a file, 20 lines in turn are enough for `watch`. A file with no time
column must be in the order of the calls. Sorted by the called number, calls to
a block of numbers look like a dialer.

Billed lengths hide evidence, so use the real length if the switch has it. A
minimum of 10 seconds or more, as in 30/6 or 60/60, hides the short calls. A
recording that fits into the minimum is seen only when nearly all calls do, and
then the short talks of a good customer look like one too. Without a minimum, a
recording or a bot can look like one, when almost no call is shorter and its
length in the record is a multiple of 6, 10 or 15 seconds. Then it is also seen
only when nearly all calls are as long. Steps of half a minute or more hide most
of the longer recordings.

The levels were set on simulated traffic, so compare the first report with the
customers you already know.

Scores and customer names stay in memory on this host. The bad calling numbers
of a customer at `review` or `act` are part of [telemetry](#telemetry-on-by-default-called-party-redacted)
while `FALCON_SHARE` is on. `falcon cdr` sends nothing.

`GET /v1/risk` returns every customer, its reasons, and its busiest caller IDs.

## Discovering new spam numbers

A number nobody has complained about yet cannot be in a list. It is found
by what it does:

1. **Trap numbers.** List the numbers and prefixes in your inventory
   that are not assigned to anyone as trap rules. The rule kind in the
   API is `honeypot`
   (`{"kind":"honeypot","subject":"number","value":"+1415555999*"}`).
   Nobody legitimate dials an unassigned number. A call to one scores 70;
   a caller that hits two in an hour scores 60 more.
2. **Behaviour.** Fan-out, sequential dialing, low answer rate, short
   calls, from the outcomes above.
3. **The same recording again.** See voice analysis below: a perceptual
   hash of the first seconds catches a prerecorded message on its third
   play, with no model involved.
4. **The network.** Telemetry carries the outcome, the trap number flag,
   and a keyed hash of the called party, so CallerAPI can see one number
   reaching many subscribers across installs. Numbers that two independent
   installs rejected, or one rejected with a failed verification, or that
   called trap numbers, are filed to the spam database.

## Voice analysis: when the model listens

A model that hears every call is a cost nobody carries. Falcon lets
signaling choose. A call is sampled when it is to a trap number, a
sequential dialer, a fan-out caller, a low-answer or short-call caller,
scored by the network, or an outbound call that is not clean. The switch
gets `X-Falcon-Sample: 1` and `X-Falcon-Sample-Seconds`, records the first
seconds with the legs on separate channels, and posts the WAV to
`POST /v1/audio?call_id=...` at hangup (the adapters do this). Budget:
`FALCON_VOICE_SAMPLES_PER_HOUR` (60) and
`FALCON_VOICE_SAMPLES_PER_CUSTOMER_HOUR` (10).

Two checks run on the host for free, before any model:

- **Repeat recording.** A 64 bit hash of the caller leg's energy envelope.
  The same message played again matches within a few bits. Three plays in
  24 hours fire `repeat_recording`. No transcript needed.
- **Monologue.** One leg talks for the whole clip, the other stays silent.
  A recording played at a person.

Then, if a provider is configured, the clip is transcribed and classified
into the CallerAPI complaint categories. A stereo clip is transcribed one
channel at a time. Falcon puts both channels on one timeline, so the
transcript shows who said what: the caller on the left channel, the callee
on the right.

```
# Any OpenAI-compatible pair: OpenAI, Groq, xAI for chat, a local Whisper server for speech
FALCON_VOICE_PROVIDER=openai
FALCON_VOICE_STT_BASE_URL=https://api.openai.com/v1
FALCON_VOICE_STT_API_KEY=sk-...
FALCON_VOICE_STT_MODEL=whisper-1
FALCON_VOICE_CHAT_BASE_URL=https://api.x.ai/v1
FALCON_VOICE_CHAT_API_KEY=xai-...
FALCON_VOICE_CHAT_MODEL=grok-3-mini

# Or the CallerAPI scan API on your account key, billed by the minute
FALCON_VOICE_PROVIDER=callerapi
CALLERAPI_API_KEY=...
```

Transcripts, categories, and summaries live in the local database and in
the call view. They are never shared. Telemetry carries the category and
score only. A scam verdict at 0.7 or above fires `voice_scam` on the
webhook with the category, summary, customer, and calling number. With
the CallerAPI provider and `FALCON_VOICE_REPORT=true` (default), a scam
verdict also files the calling number in the spam database.

The provider receives the audio for transcription. Falcon sends a long
recording in pieces and joins the text, so the whole call is transcribed.

## Run

```bash
cp .env.example .env
go test ./...
go run ./cmd/falcon
```

Docker, built from source:

```bash
sed "s/^FALCON_TOKEN=.*/FALCON_TOKEN=$(openssl rand -hex 32)/" .env.example > .env
FALCON_VERSION=$(make -s version) docker compose up --build
```

`FALCON_VERSION` is the release you build. `make -s version` prints the
latest release tag in your checkout. Run `git fetch --tags` first. The
dashboard and the boot log show it. Compose publishes port 8090 on
`127.0.0.1` only.

Docker, the published image:

```bash
FALCON_TOKEN=$(openssl rand -hex 32); echo "FALCON_TOKEN=$FALCON_TOKEN"
docker run -d --name falcon -p 127.0.0.1:8090:8090 -v falcon-data:/data \
  -e FALCON_LISTEN=0.0.0.0:8090 -e FALCON_TOKEN="$FALCON_TOKEN" \
  ghcr.io/callerapi/falcon:latest
```

The image keeps its database in `/data`. Pin a version tag in production.
Keep the printed token. The switch and the dashboard need it.

Open `http://127.0.0.1:8090`. Set `FALCON_LISTEN=0.0.0.0:8090` if the process
runs in a container.

On a listen that is not loopback, Falcon refuses to start unless
`FALCON_TOKEN` has at least 32 characters and is not an example value.
Publish port 8090 to a private address only, never to the internet. Send
that token in
`X-Falcon-Token`, in `Authorization: Bearer`, or as `?token=` for the
dashboard and event streams.

## Screen a call

```bash
curl -sS -X POST http://127.0.0.1:8090/v1/screen \
  -H 'Content-Type: application/json' \
  -H "X-Falcon-Token: $FALCON_TOKEN" \
  -d '{"switch":"curl","source_ip":"198.51.100.20","raw_sip":"INVITE sip:+15551212@ex SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20;branch=z9hG4bK1\r\nFrom: <sip:+14155550100@ex>;tag=1\r\nTo: <sip:+15551212@ex>\r\nCall-ID: demo\r\nUser-Agent: friendly-scanner\r\nMax-Forwards: 70\r\n\r\n"}'
```

Switch adapters for Asterisk (and the FreePBX family), FreeSWITCH (and
FusionPBX), Kamailio, and OpenSIPS live in `adapters/`. Each one is tested
in CI against a live Falcon on a real switch container.

On a class 4 or wholesale ingress run `FALCON_PROFILE=carrier`. The default
scoring is tuned for a PBX trunk and rejects a normal call center CLI
within its first hour there. The carrier profile keeps hard blocks and
turns everything else into a flag. See `adapters/README.md`.

Falcon fails open when it cannot parse the request. The switch continues the
call.

## Screen over SIP, no script

A switch or SBC with no script hook routes the INVITE to Falcon first, as
it would to a redirect server. Falcon answers `302` to continue or `603`
to drop and is out of the dialog. Signaling and media stay on the switch.

```
FALCON_SIP_LISTEN=0.0.0.0:5060
FALCON_SIP_PEERS=203.0.113.10,198.51.100.0/24
```

`FALCON_SIP_PEERS` is the gate: only those IPs and CIDRs get an answer.
`OPTIONS` gets `200 OK` for health probes. UDP and TCP on one port. This is
the path for Sansay, Sippy, PortaSwitch, Metaswitch, Ribbon, Oracle,
AudioCodes, Cisco CUBE, and any proprietary class 4 platform. Details and
per-vendor notes are in `adapters/README.md`. This path does not read
`X-Falcon-Customer`, so it does not reject a caller ID that a customer
does not own. Use the call bridge for that check.

## Call bridge: Falcon in the call

The bridge puts Falcon in the call itself. Falcon screens each call,
carries it, records both sides, and checks the answer. It needs no script
on the switch and no Asterisk.

On the Falcon host:

```
FALCON_SIP_MODE=bridge
FALCON_SIP_LISTEN=0.0.0.0:5060
FALCON_SIP_PEERS=203.0.113.10        # the switch addresses, comma separated
FALCON_MEDIA_IP=203.0.113.20         # Falcon's public address
FALCON_BRIDGE_CARRY=all              # carry every call, like a PBX
```

Open UDP and TCP 5060 and UDP 20000 to 29999 (the RTP ports) from the
switch to Falcon. Falcon drops all SIP from addresses that are not in
`FALCON_SIP_PEERS`.

A call that reaches Falcon over TCP also leaves it over TCP. The switch must
then accept TCP from Falcon on the port in its `Via` header, and so must the
Send to address of a route.

### Outbound calls

Outbound calls are calls your customers send to the switch. They reach
Falcon through the switch's carrier routing.

1. Add Falcon as a carrier. Its address is `FALCON_MEDIA_IP`, port 5060.
   Give it a rate card for the destinations you want screened, for example
   prefix `1` for all of North America.
2. Put that carrier first in the routing of the customers you want
   screened. Set its rate to 0 or give it the top priority, so least-cost
   routing tries it first.
3. Add Falcon as a customer, with IP authentication on Falcon's address.
   Falcon sends each call back to the switch as this customer. Give it the
   same routing as your real customers.
4. Exclude the Falcon carrier from the routing of the Falcon customer. If
   the Falcon carrier is inside a shared rate card, exclude it by name.
   Otherwise the switch sends Falcon's calls back to Falcon, and Falcon
   refuses them with `482 Loop Detected`.
5. Optional: in Falcon, open Rules, Your customers. Add each customer
   with its account ID and its numbers: the caller IDs it uses and its
   DIDs. Falcon then names the customer on each call from one of these
   caller IDs. Without this step, Falcon still labels these calls
   outbound. Falcon does not add a country code. Save a number with `+`
   and its country code if the switch sends the country code, and without
   both if it does not. If the switch sends both forms, save both.
6. Optional, after step 5: to reject a caller ID that the customer does
   not own, make the switch add `X-Falcon-Customer: <account ID>` to each
   outbound call it sends to Falcon. Without this header, a caller ID on
   no list passes, and a caller ID of another customer is labeled with
   that customer. Before you add it:
   - Use the account ID exactly as you saved it, upper and lower case
     too. Falcon does not check the caller ID for an unknown account ID
     or a customer with no numbers.
   - Do not add it to inbound calls. The caller is not on the customer's
     list, so Falcon rejects the call.
   - Make the switch remove `X-Falcon-Customer` and `X-Falcon-Direction`
     from the calls your customers send. Falcon trusts both: it uses the
     first `X-Falcon-Customer`, and it does not check the caller ID of a
     call marked `inbound`.
   - For a hidden caller ID, make the switch send the customer's number
     in `P-Asserted-Identity` or `Remote-Party-ID`. Without it, Falcon
     rejects the call.

### Inbound calls

Inbound calls are calls from a carrier to a DID. Most switches send a DID
call straight to its destination and skip the carrier routing, so the
outbound steps do not put DID calls through Falcon. Point the DID at
Falcon, and tell Falcon where the DID goes:

1. In Falcon, open Threats, Vendors, and add a route. Prefix: a tech
   prefix of your choice, for example `7001`. Vendor name: the customer.
   Send to: the address that receives the DID now, as `host:port`. Strip
   prefix: Yes. Carry: Every call.
2. On the switch, set the DID destination to the SIP address
   `7001<DID>@<FALCON_MEDIA_IP>:5060`.
3. Make sure the destination accepts calls from Falcon's address.
4. In Falcon, open Rules, Your customers, and add the DID to the
   customer that owns it. Falcon then labels these calls inbound and
   names the customer.

Some destinations can only be reached through the switch, for example a
phone that registers to it. Then point the DID at Falcon with the number
of a second DID, the one that rings the phone, and add no route. Falcon
sends the call back to the switch, and the switch delivers that number
to the phone. The switch must deliver a call to one of its own DIDs
internally, not through a carrier.

Do not leave Send to empty for a DID route. An empty Send to sends the
call back to the switch, which sends it to the DID, which points at
Falcon. Falcon refuses that loop with `482` and cancels its own call at
once, so the switch does not try its other carriers.

A call can pass Falcon twice: out from one of your customers, and back in
to one of your DIDs. Falcon carries both legs, because the DID route
sends the second one to another address.

### Test it

1. Outbound: call any number on a screened route from a phone of a
   screened customer. The call connects as usual.
2. Inbound: call the DID from a mobile phone.
3. In Falcon, open Calls. Each test call is there with its direction.
   Open the call to play the recording. With a voice provider, the
   transcript follows a few seconds after the hangup.

When a test call fails:

| What you see | Cause and fix |
| --- | --- |
| The call is not in Falcon | The switch address is not in `FALCON_SIP_PEERS`, or the firewall blocks 5060. The Falcon log counts dropped requests and names the last address |
| The switch gets `503` with `X-Falcon-Bridge: outbound-failed` | Falcon could not send the call back. The Falcon log names the reason |
| The Falcon log says the switch refused Falcon with `401`, `403`, or `407` | Step 3 of the outbound setup is missing, or the switch firewall blocks Falcon's address |
| The switch gets `482 Loop Detected` | Step 4 of the outbound setup is missing, the DID destination has no tech prefix, or a DID route has an empty Send to |
| An inbound call rings nowhere and never reaches Falcon's Calls page | The DID destination does not point at Falcon |

### What Falcon does with each call

With `FALCON_BRIDGE_CARRY=all` (Settings, Call bridge, Carry: Every call),
Falcon carries every call that is not a hard block. A hard block in
enforce mode gets `603`. Past `FALCON_BRIDGE_MAX_CALLS` (1000) calls, a
call gets `503` and the switch routes it to the next carrier. Size the
host and the RTP ports for your peak.

With `FALCON_BRIDGE_CARRY=suspicious` (the default), Falcon carries only
the calls it wants to hear. The switch must try the next carrier after a
`503`:

| Decision | Bridge |
| --- | --- |
| Allow, flag | `503` before any answer. The switch routes the call to the next carrier. Nothing is recorded |
| Reject, enforce mode | `603`. The switch drops the call |
| Challenge, or reject in monitor mode | Falcon carries the call and records both sides |
| Flag from `caller_fanout` | One call in `FALCON_BRIDGE_FANOUT_EVERY` (20) is carried and recorded. The rest get `503` |
| Allow | One call in `FALCON_BRIDGE_CLEAN_EVERY` (0, off) is carried, so the FAS guard also checks ordinary traffic |

Falcon decides the direction of each call. A caller ID that one of your
customers owns is outbound for that customer. A call to a number that
one of your customers owns is inbound for that customer. Else a call
that Falcon sends back to the switch is outbound, and a call on a route
with a Send to address is inbound. A switch can also send
`X-Falcon-Direction: inbound` or `outbound`, and name the customer with
`X-Falcon-Customer`. `FALCON_SIP_DIRECTION=inbound` or `outbound` sets one
direction for every call. When the header or the setting gives the
direction, Falcon does not look up the customer by number. Only
`X-Falcon-Customer` names it then.

The bridge does not create FAS of its own:

- It never answers the caller before the far end answers. Ringing and early
  media go through.
- A hangup on either side hangs up the other side at once. A cancel goes
  through to the far end.
- A call with no audio in either direction for `FALCON_RTP_TIMEOUT` (30s)
  ends. No call lasts longer than `FALCON_BRIDGE_MAX_DURATION` (4h).
- On shutdown Falcon hangs up both legs of every call it carries. It also
  finishes the calls that it still screens, and so does the redirect
  listener. That takes up to `FALCON_SIP_TIMEOUT` (2s). Docker kills a
  container after 10 seconds. With a timeout of more than 5 seconds, set
  `stop_grace_period` to the timeout plus 10 seconds.
- After a crash or a kill, Falcon hangs up both legs of every call that
  was up when it starts again. Run it under a supervisor that restarts
  it, such as a Docker restart policy or systemd. Falcon may miss a call
  that was answered in the moment of the crash. The switch's own RTP
  timeout ends that call, and every call if the host does not come back,
  so keep it on.
- A loop guard refuses a call that Falcon itself sent.

The bridge fails clean. A call it cannot carry gets `503`, so the switch
routes it: no early offer, no free RTP port, more than
`FALCON_BRIDGE_MAX_CALLS` (1000) calls up, or a far end that refuses
Falcon. If the switch refuses Falcon with `401`, `403`, or `407`, the log
says to add Falcon as a customer with IP authentication.

`FALCON_RTP_PORT_MIN` and `FALCON_RTP_PORT_MAX` (20000 to 29999) are the
media ports. Open them on the firewall. `FALCON_MEDIA_IP` is the address
Falcon puts in SDP. Set it when the host has more than one address.

### Vendor routes

To check the answers of one vendor, give it a tech prefix. Threats, Vendors
saves the route: a prefix, a name, and where to send the call.

1. On the switch, add the prefix in front of the number for that vendor's
   route, and route the prefix to Falcon.
2. In Falcon, add the route with "Strip prefix" on. Leave "Send to" empty to
   send the call back to the switch, or give the vendor `host:port`.
3. Set "Carry" to "Every call" to hear all of that vendor's calls.

Vendors then lists the bridged calls, answers, and false answers per
vendor. The longest matching prefix wins.

## FAS guard

On every bridged call Falcon listens to the far end after it answers. It
hears these kinds of false answer supervision:

| Kind | What Falcon hears |
| --- | --- |
| `ringback` | A ringing tone after the answer: US, UK, and European cadences |
| `busy` | A busy or reorder tone after the answer |
| `sit` | The three intercept tones in front of an announcement |
| `dead_air` | The far end answers and never speaks, for 4 seconds or more |

`FALCON_FAS_MODE` sets what Falcon does. Settings changes it at runtime.

| Mode | Effect |
| --- | --- |
| `monitor` (default) | Falcon records the false answer, marks the call, and alerts. The call goes on |
| `enforce` | Falcon holds the answer. The caller hears the far end as early media and is not billed. The answer goes through when a person speaks |
| `off` | No detection |

In enforce mode a tone that goes on past `FALCON_FAS_MAX_RINGBACK` (60s),
or an intercept, fails the call back to the switch with `480`, and the far
end is hung up. The switch can then route again. Silence for
`FALCON_FAS_HOLD` (2s) lets the answer through, so a quiet person is never
cut off.

The call view shows the timeline: setup, false answer, and conversation.
Vendors totals the false answers and the billed seconds per vendor.

## Recordings and transcripts

Each bridged call is one stereo WAV: the caller on the left channel, the
callee on the right. The file is in `FALCON_RECORDINGS_DIR` (default: a
`recordings` folder next to the database). Falcon keeps it for
`FALCON_RECORDING_RETENTION_DAYS` (7), which Settings can change. A
recording stops at `FALCON_RECORD_MAX_SECONDS` (1800).

The call view plays the recording in the browser. Lanes under the player
show when each side spoke. With a voice provider, the transcript is split
by speaker. A click on a line plays the audio from that point.

A recording is served only to a signed-in operator, at
`GET /v1/recordings/{id}.wav`. It never goes into telemetry.

## Score

The engine adds weights and caps the total at 100.

| Band | Score | Action |
| --- | --- | --- |
| low | 0-39 | allow |
| medium | 40-59 | flag |
| elevated | 60-79 | challenge |
| high | 80-100 | reject |

Thresholds are `FALCON_FLAG_SCORE`, `FALCON_CHALLENGE_SCORE`, and
`FALCON_REJECT_SCORE`. Settings, Sensitivity changes them at runtime. The
presets are Relaxed, Balanced, Strict, and Carrier. The three levels stay
editable one by one.

Hard rejects skip the score: a deny rule, a spam feed hit, or an IP intel
`block` row. The response carries `X-Falcon-Block` with the source.

## STIR/SHAKEN

Verification is on by default. Falcon loads the trusted CA list from the
public STI-PA endpoint and the CRL from the STI-PA download, and refreshes
both on a timer. Each screened Identity header gets a `verstat`:

| Verstat | Meaning |
| --- | --- |
| `TN-Validation-Passed` | Signature, chain, validity, CRL, freshness, orig, and dest all check out. |
| `TN-Validation-Failed` | At least one check failed. The reasons say which. |
| `No-TN-Validation` | No Identity header, the certificate could not be fetched in time, the caller ID is hidden and `P-Asserted-Identity` has no number to compare with the signed one, or the signature names another called number. |

Falcon compares the signed called number with the Request-URI, or with `To`
when the Request-URI holds no number. The country code, a national zero, and a
tech prefix may differ. A forwarded call looks the same as a signature copied
from another call, and so does a toll-free number that was changed to its
routing number. Such a call does not fail. It gets `No-TN-Validation` and 10
points. If your switch changes the called number, let it ask Falcon first.

On the call bridge, the called number is the one that Falcon calls. `To` counts
there only when the Request-URI has no user part.

A user part with a letter in it, such as `alice911`, is a name and not a number,
and a password is not part of the number. When the Request-URI holds a name, a
host, or a short number such as `988`, Falcon can not see that a signature was
copied from the call that `To` names. Such a copy passes. `To` does not count for
a name that starts with a digit and holds seven or more of them, such as
`14155550100-pbx`. A signed call to it gets the 10 points.

For an emergency call, `911`, `112` and each address of the `urn:service:sos`
family, such as `urn:service:sos.police`, count as the same. In the Request-URI
they count whatever `To` says, so `911` and `112` are never read as an
extension.

FreeSWITCH is different for a service address. It sends a call to one to the
user of `To`, or back to the number in `From` when `To` has no user. So behind
FreeSWITCH, a service address in the Request-URI counts only when `To` has one
too, or `911` or `112`. Asterisk 20.9.3 with PJSIP does not take a call with a
`urn:` address, so Falcon does not see one there. Other versions of Asterisk are
not tested. OpenSIPS 3.6 can not read a `urn:` address with the word `service` in
capital letters, such as `urn:Service:sos`, and such a call gets the 10 points.

Falcon compares the signed calling number with `P-Asserted-Identity`, or with
`From` when that header is missing or hides the number. Ten digits also match
the signed number with a 1 in front, because North American switches often leave
out the 1. With a plus, ten digits are a number abroad and do not match. A
national number of another country does not match either, so send the country
code.

`P-Asserted-Identity` can hold two values, in one header or in two. An IMS core
puts a name first and the number second, such as `<sip:alice@ims.example>` and
`<tel:+12125550100>`. Falcon then reads the number. When the first value holds a
number, Falcon reads that one, because a switch can show it as the caller.

The switch never waits on a cold cache. A fetch that misses the per-call
budget (`FALCON_SHAKEN_BUDGET`, default 400 ms) returns `No-TN-Validation`
and warms the cache for the next call. Chains are cached for an hour.

The signer's SPC and organization are on the event, in `X-Falcon-Signer`,
and summed in Threats, Signers. A deny rule on an SPC rejects every call
that provider signs.

Air-gapped hosts: set `FALCON_SHAKEN_CA_FILE` to a PEM bundle and set
`FALCON_SHAKEN_CA_URL=off` and `FALCON_SHAKEN_CRL_URL=off`.

### The STI-PA list is verified

The CA list from the STI-PA is a JWS. Falcon checks its ES256 signature with
the certificate the list names, requires that certificate to come from the
same host as the list and to name the STI-PA, checks its validity period
and the list's `exp`, and refuses a list whose sequence number is lower
than the last one accepted. A refresh that fails any check keeps the last
good list. Two optional tightenings:

```
FALCON_SHAKEN_PA_PIN=<base64 SHA-256 of the list-signing certificate's SPKI>
FALCON_SHAKEN_PA_ROOT_FILE=/etc/falcon/sti-pa-root.pem
```

To compute the pin from the certificate the list currently names:

```
openssl x509 -in ca-listCert.crt -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

`FALCON_SHAKEN_VERIFY_LIST=false` turns the check off for a lab rig and
logs a warning at start.

## Telecom IP intel

The table is a CSV of CIDR blocks:

```
cidr,provider,risk,tags,source
192.0.2.128/27,Northwind Voice,trusted,official|voice,provider
198.51.100.64/27,Unregistered cloud voice,block,voip,abuse
```

`risk` is `trusted`, `neutral`, `suspicious`, `hostile`, or `block`. A `block`
row is a hard reject. `hostile` adds 60, `suspicious` adds 30. Longest prefix
wins. A bare IP is a `/32`.

```
FALCON_IP_INTEL_FILE=/data/ipintel.csv
FALCON_IP_INTEL_URL=https://api.callerapi.com/api/ip-intel/v1/list.csv
FALCON_IP_INTEL_REFRESH=1h
```

Load a file, a URL, or both. A local row overrides a hosted one. With a
CallerAPI key, `FALCON_IP_INTEL=true` loads the hosted table. A key alone
gets the abuse list. The provider overlay needs the admin switch. The switch
gets `X-Falcon-Provider`. A starter file is in `examples/ipintel.csv`.

Zoom walkthrough: `falcon demo seed`, then `FALCON_DEMO=true` and
`falcon demo swap paid`. See `examples/demo/README.md`.

## FCC autopilot

List the carriers that send you calls in Rules, Upstream carriers: a name,
the RMD number or FRN, the addresses they send from, and their signer codes.
Every 6 hours Falcon checks each one against the FCC standing of every
provider: the Robocall Mitigation Database, FCC removal orders, and final
determination orders.

| Standing | What it means |
| --- | --- |
| In the RMD | The provider has a filing and no FCC order. |
| Not in the RMD | The filing is gone. Under 47 CFR 64.6305(g) you may not accept its calls directly. |
| Removed from the RMD | An FCC order removed it. The same rule applies. |
| FCC block order | A final determination order names it. Under 47 CFR 64.1200(n)(3) downstream providers must block its traffic. |
| Number not found | The RMD number or FRN you entered is not on the list. Check it. |

Falcon blocks an upstream only when its RMD number or FRN matches. A name
alone gives a warning and never a block. When one FRN has an order on one
filing and a clean filing next to it, Falcon also asks for the RMD number.

`monitor` (the default) records each change of standing, alerts on the
webhook, and puts the upstream on the Overview with the one action that
settles it. `enforce` also adds a deny rule for every address and signer
code of each upstream under an order. The autopilot owns those rules. It
replaces them on each pass, removes them when the FCC lifts the order or the
upstream leaves the registry, and never touches your own rules. A failed
fetch keeps the last list, so a network fault never lifts a block.
Settings, FCC autopilot changes the mode at runtime. `FALCON_FCC_MODE` is
the start value.

CallerAPI serves the list to installs that share telemetry for a day or
carry a key. Falcon downloads the whole list and matches on this host, so
CallerAPI never learns who your upstreams are. A host with no outbound
access reads the same JSON from `FALCON_FCC_FILE`. `FALCON_FCC=false` turns
the autopilot off. The upstream registry stays.

Overview also names calls signed by a provider under an FCC order. That
match uses the company name on the signing certificate, so the action is a
signer rule you choose.

## Lists

```bash
curl -sS -X POST http://127.0.0.1:8090/v1/rules -H "X-Falcon-Token: $FALCON_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"deny","subject":"spc","value":"1234","note":"gateway under traceback","ttl":"168h"}'
```

`subject` is `number`, `ip` (an address or a CIDR), or `spc`. `ttl` is
optional. Rules apply on the next INVITE. The dashboard adds and removes them
from any row.

## API

All endpoints take the token. Ranges are `range=15m|1h|6h|24h|7d|30d` or
`from` and `to` as RFC 3339.

| Method and path | Purpose |
| --- | --- |
| `POST /v1/screen` | Score one request. |
| `GET /v1/overview` | The home screen in one request: protection state, totals, the latency Falcon adds, the trend, the items that need a decision, and the latest stopped callers. |
| `POST /v1/insights/dismiss` | Hide one item of the overview for `hours` (default 24). Body: `key`, `hours`. |
| `GET /v1/events` | Events. Filters: `verdict` (`blocked`, `flagged`, `allowed`, `stopped`), `recorded`, `fas`, `bridged`, `action`, `verstat`, `ip`, `spc`, `provider`, `fingerprint`, `direction`, `customer`, `number`, `q`. Cursors: `before` and `after`, each with an event `id`. |
| `GET /v1/events/{id}` | One event with raw SIP, the verification result, the reasons in words, the bridged call, the recording URL, and the transcript turns. |
| `GET /v1/events.csv` | CSV export with the same filters. |
| `GET /v1/recordings/{id}.wav` | A recording. Range requests work, so the player can seek. |
| `GET /v1/suspects` | Calling numbers worth acting on. The most flagged calls first. |
| `GET /v1/vendors` | Bridged calls, answers, and false answers per vendor route. |
| `GET|POST /v1/routes`, `DELETE /v1/routes/{id}` | Vendor routes for the bridge: `prefix`, `label`, `target`, `strip`, `carry` (`all` or `suspicious`). |
| `GET /v1/modules` | The built-in add-ons and their state. |
| `GET /v1/numbercheck/view`, `POST /v1/numbercheck/import`, `GET|PUT /v1/numbercheck/schedule` | Number check: the list, a file import (multipart `file`), and the recheck schedule. |
| `GET /v1/stats` | Counts, top lists, and a dense timeseries. |
| `GET /v1/histogram` | Ten score buckets and the live thresholds. |
| `GET /v1/parties?by=signer|provider|ip|fingerprint|customer|caller` | Per-entity totals, reject rate, attestation mix, verstat, distinct callers, and the network score for signers and tools. |
| `GET /v1/rules`, `POST /v1/rules`, `DELETE /v1/rules/{id}` | Allow and deny rules. |
| `GET|POST /v1/upstreams`, `GET|DELETE /v1/upstreams/{id}` | Upstream carriers with their FCC check: `name`, `rmd`, `frn`, `ips`, `spcs`, `contact`, `note`. Send `id` to update. |
| `GET /v1/compliance` | FCC autopilot mode, list state, and log. |
| `GET|POST /v1/tracebacks`, `GET|POST /v1/tracebacks/{id}` | Traceback cases. Open one with `from`, `to`, `call_at` (UTC), `reference`, `window_minutes`, `requested_at`. Update `status` (`open` or `answered`), `answer`, `note`. |
| `GET /v1/upstreams/report?month=YYYY-MM`, `GET /v1/upstreams/report.csv` | Traffic, blocks, and traceback cases per upstream for one month. |
| `GET /v1/stream` | Server-sent events, one per screened request. A message with a `type` says that the call `event_id` got a recording or a transcript (`voice`) or is a false answer (`fas`). Falcon ends the stream of a client that is more than 1,024 messages behind. Connect again, and ask `GET /v1/events` with `after` for the rest. |
| `POST /v1/reload` | Reload the IP intel table, the trust list, the CRL, and the rules. |
| `GET /v1/settings`, `PUT /v1/settings` | Runtime settings: `mode`, `fas_mode`, `fcc_mode`, retention, raw SIP retention, recording retention, bridge sampling, and the three score levels. Telemetry is not a runtime setting. |
| `GET /v1/alerts`, `GET|PUT /v1/alerts/settings`, `POST /v1/alerts/test` | Fired alerts, webhook and thresholds, a test message. |
| `GET /v1/audit` | Who changed what. |
| `GET /v1/traceback.zip?case=|spc=|number=|ip=|fingerprint=` | The traceback pack. |
| `POST /v1/outcome` | How a call ended: `call_id`, `answered`, `duration_s`, `hangup_cause`. |
| `POST /v1/audio?call_id=` | A sampled call as WAV (body or multipart `audio`). A stereo file keeps the caller left and the callee right. |
| `POST /v1/voice/transcript` | A transcript a switch made itself, joined to the event by `call_id`. |
| `GET /v1/voice/samples` | Clips with features, transcript, turns, category. |
| `GET|PUT /v1/customers`, `GET|DELETE /v1/customers/{id}` | Customers and the numbers they may present; activity per customer. |
| `GET /v1/status`, `GET /v1/config`, `GET /v1/health` | State, redacted configuration, liveness. |
| `GET /metrics` | Prometheus text. Send `FALCON_METRICS_TOKEN`, or `FALCON_TOKEN` when the metrics token is empty. |

## Built-in add-ons

Every add-on is part of the binary. There is nothing to install. Settings,
Add-ons lists each one as on, off, or needing a key, with the variable
that turns it on. `GET /v1/modules` returns the same list.

| Add-on | Turn it on |
| --- | --- |
| STIR/SHAKEN verification | On by default |
| Telecom IP abuse list | `FALCON_IP_INTEL=true` with a key, or `FALCON_IP_INTEL_FILE` |
| Spam list | `CALLERAPI_API_KEY` and `FALCON_SPAM_FEED=true` |
| Live reputation | `CALLERAPI_API_KEY` and `FALCON_VOICE_FIREWALL=true` |
| Business Caller ID | `CALLERAPI_API_KEY` |
| Network reputation | `FALCON_SHARE=true` and `FALCON_REPUTATION=true` (both default) |
| FCC autopilot | `FALCON_FCC=true` (default) and sharing, a key, or `FALCON_FCC_FILE` |
| Call bridge and recording | `FALCON_SIP_LISTEN` and `FALCON_SIP_MODE=bridge` |
| FAS guard | The call bridge |
| AI voice analysis | `FALCON_VOICE_PROVIDER=callerapi` or `openai` |
| Number check | `CALLERAPI_API_KEY` |

### Number check

Threats, Your numbers keeps a list of your own numbers and shows which
ones carriers and apps flag. Import a file. Falcon sends it to CallerAPI
with the API key, and CallerAPI reads the numbers out of it. CSV,
spreadsheets, PDF, JSON, and plain text all work. The file does not need a
fixed column. Each check costs 1 credit. A repeat check of the same
number costs 1 credit. A file with no numbers, or one that CallerAPI
cannot read, costs 1 credit. Flagged numbers are first.

The same page rechecks that list on a schedule. Pick the interval, the
days, the hours, and the time zone. Cron runs the checks. Each recheck
costs 1 credit per number. A list that is still running does not start a
second pass. If the account is out of credits, the current results stay
and the next slot tries again.

## Monitor

`FALCON_MODE=monitor` scores every INVITE and stores the real decision.
The answer to the switch is allow. `X-Falcon-Monitor` is `reject` or
`challenge` when that decision was held. The dashboard still shows the
real action, so you can see what enforce would drop.

`FALCON_MODE=enforce` is the default. The switch applies the decision.

Use monitor for the first week on a live ingress. Hard blocks are held
too. The Overview counts the calls that monitor let through. When the
calls look right, open Settings, Protection and choose Enforce. No restart
is needed. `FALCON_MODE` is the value a new install starts with.

## Updates

Falcon compares its version with the public GitHub release every six
hours. A newer tag raises one alert. The webhook and the Overview show
it. Falcon does not download or install that release. You pin the image.

`FALCON_UPDATE_CHECK=false` stops the check. A `dev` build does not check.

## Fleet

One Falcon screens one switch. A second process, the hub, is the place
you look at all of them. The hub is the same binary.

Generate one fleet token on the hub with `openssl rand -hex 32`. Copy that
same value to every member. A hub or member refuses to start when the
token is shorter than 32 characters or is an example value.

On the hub:

```
FALCON_FLEET_HUB=true
FALCON_FLEET_TOKEN=<output of openssl rand -hex 32>
```

On every switch, including the spare:

```
FALCON_FLEET_URL=http://hub:8090
FALCON_FLEET_TOKEN=<the same value as the hub>
```

Each member copies new events to the hub every 30 seconds. The copy
includes the called number and stays on your network. The hub does not send
these copies to CallerAPI and leaves them out of its hourly counts. Each
switch shares its own calls, or none with `FALCON_SHARE=false`.

The hub's own allow and deny rules are the shared list. Members pull
them and keep their own local rules. A local rule with the same value
wins. Post a deny rule on the hub and every switch has it within 30
seconds.

Members also pull caller counts for the other switches and add them in
memory at score time. There is no network call on the INVITE. A hub that
is down leaves each switch with its own counts. Counts older than two
intervals are ignored. The hub scores with the copies it holds. So when a
switch shares, the hub or a member, a reason in the event of its own call
can say what that caller did on all switches together in the last hour,
such as how many numbers it reached. That includes the calls of a switch
with `FALCON_SHARE=false`. If no such figure may leave your network, turn
sharing off on every switch.

Point the switch at the primary Falcon. On timeout, send the next INVITE
to the spare, or continue the call. The spare pulls the same rules and
the same counts. It does not need a copy of the primary database.

## Grafana

Each switch exposes `GET /metrics`. Prometheus stores the samples on disk.
Grafana reads Prometheus. A restart of Falcon does not delete that history.
`rate()` treats the counter reset as a new process.

`PROMETHEUS_RETENTION` sets how long Prometheus keeps samples. The default
is 30 days. Examples are `15d`, `30d`, and `90d`. The value is read when
the Prometheus container starts.

Call records on a switch use other settings. `FALCON_RETENTION_DAYS`
(default 30) keeps decisions. `FALCON_RAW_SIP_RETENTION_DAYS` (default 7)
keeps raw SIP.

1. Set `FALCON_METRICS_TOKEN` to one long random value on every switch.
2. Restart each Falcon.
3. From `monitoring/`, copy `.env.example` to `.env`.
4. Set `GRAFANA_ADMIN_PASSWORD` and `PROMETHEUS_RETENTION` in that file.
5. Copy `prometheus/token.example` to `prometheus/token`.
6. Put the metrics token on one line in `prometheus/token`. Do not write Bearer.
7. Edit `prometheus/targets.yml`. Add one block per switch. Set `switch` and `site`.
8. Run `docker compose up -d` in `monitoring/`.
9. On the host, open `http://127.0.0.1:3000`. From another machine, use an SSH tunnel or VPN. Sign in as `admin`. Open Falcon, then Falcon fleet.

Prometheus reads `targets.yml` every 30 seconds. A new switch appears after
that read. A change to `prometheus.yml` needs a restart of the Prometheus
container.

The Grafana password is stored in the Grafana volume on first start. A
later edit of `.env` does not replace it. Delete the volume to set a new
password.

### Upgrading from Prometheus 2

`monitoring/docker-compose.yml` moves from Prometheus 2.54.1 to 3.17.0.
Prometheus 3 reads the history that version 2 stored. To roll back, set the
image to `prom/prometheus:v2.55.1`, not lower. An older version may not read
what Prometheus 3 stored. See the
[migration guide](https://prometheus.io/docs/prometheus/latest/migration/).

### Upgrading from Grafana 11

Back up the grafana-data volume before upgrading. To roll back, restore
that backup, then return to the previous Grafana image.

Angular plugins were removed in Grafana 12. Any Angular panel plugin stops
working.

Grafana 13 moves dashboards into unified storage. You cannot downgrade
afterwards without a backup.

The annotations table rewrite needs 2 to 3 times that table's size in free
disk space.

To use a Grafana you already run, add a Prometheus data source and import
`monitoring/grafana/dashboards/falcon.json`. The data source uid in that
file is `falcon`. Change the uid in the file if your source uses another.

## Alerts

A watcher evaluates the last 15 minutes every minute and posts to a
webhook when a threshold is crossed: overall reject rate, STIR/SHAKEN
failure rate, per-signer reject rate, and a stale STI-PA list. Each rule
sits behind a minimum call count and fires at most once an hour per key.
Set the webhook and thresholds in Settings, Alerts or with
`PUT /v1/alerts/settings`. `POST /v1/alerts/test` sends one. Fired alerts
are listed at `GET /v1/alerts`. The payload carries a Slack compatible
`text` field and a `falcon` object with the details, so a Slack incoming
webhook works as is and any JSON receiver gets the structure.

## Audit log

Every change made through the API is recorded with the actor, the action,
the subject, and the detail: rules added or deleted, settings, alert
settings, reloads, traceback exports. `GET /v1/audit` lists them. Settings,
System shows the latest changes. The actor is the dashboard user, the
token, or the query token, with the client address.

## Traceback requests

Under 47 CFR 64.1200(n)(1) you must answer a traceback request within 24
hours. Threats, Tracebacks takes the request as it arrives: the calling
number, the called number, the call time in UTC, and the case reference.
Falcon searches its own call log within the window you choose (10 minutes
by default), picks the nearest call, and names the upstream that owns its
source address or signer code in Rules, Upstream carriers. It writes the
answer: who handed the call over, their RMD number and traceback contact,
their FCC standing, the Call-ID, and the STIR/SHAKEN result. Copy it into
the portal, mark the case answered, and keep the pack. A call your own
customer sent is answered with that customer. The called number never
leaves this host.

A switch can send a number without its `1`, or with `011` in front. Falcon
finds these calls too, and the answer shows the number as the call log has
it, such as `+3125550188`. A number abroad can have the same ten digits, so
look at the INVITE in the pack before you send that answer. Write a number
abroad with its `+`.

FreeSWITCH and Asterisk write the tech prefix of a vendor route in `To` as
well. When the log has no call to the number of the request, Falcon looks for
called numbers that end with it, if it has ten digits or more. The answer shows
the number with the prefix. Enter the called number when you have it. Without
it, Falcon names the nearest call of the calling number, and a robocaller can
make many calls in the same second.

Each open case is on the Overview with the time left. Six hours before the
deadline it turns critical.

Threats, Upstreams is the month per upstream: calls, blocks, flags, spam
list and trap number hits, failed verification, unsigned or C-attested calls,
traceback cases, and the FCC standing. Traffic from an address that no
upstream owns gets its own row. `GET /v1/upstreams/report.csv?month=YYYY-MM`
is the file to keep as evidence that you know your upstreams.

```bash
curl -sS -X POST http://127.0.0.1:8090/v1/tracebacks -H "X-Falcon-Token: $FALCON_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reference":"TB-2041","from":"+13125550101","to":"+14155550123","call_at":"2026-10-21 13:36:00"}'
```

## Traceback pack

`GET /v1/traceback.zip?spc=8080&range=7d` (or `number=`, `ip=`,
`fingerprint=`, `provider=`) builds the archive a traceback request asks
for: `events.csv`, `events.json`, one raw INVITE per call under `sip/`, the
signer certificate chains still in the verifier cache under
`certificates/`, `summary.json`, and a `README.txt` that explains every
column. Threats, Signers has a `Traceback` button per signer, and the call
view has one for the calling number. `number=` can hold several forms of a
number with commas between them. Write the country code. Brackets, dashes, and
a plus that is not written as `%2B` are fine. The export is written to the
audit log.

A traceback case has its own pack, `case=` with the id of the case. A pack
stops at the newest 5,000 calls, and `truncated` in `summary.json` is then
true. The calls that the case found are in its pack also when they are older.

## Storage

Every screen writes a row to the SQLite file at `FALCON_DB_PATH`. Decisions
are kept for `FALCON_RETENTION_DAYS` (default 30). The raw SIP message on each
row is scrubbed after `FALCON_RAW_SIP_RETENTION_DAYS` (default 7) while the
decision stays. Both are editable at runtime from Settings or
`PUT /v1/settings`. `FALCON_STORE_RAW_SIP=false` never writes raw SIP.
Recordings have their own window, described under the call bridge.

At 200 calls per second, give Falcon 512 MB of memory or more, page cache
included. With 256 MB the alert check took 18 to 21 seconds in our test and read
about 1 GB from the disk each time, once large customers had rejected calls.

If you set S3 variables, Falcon writes JSONL objects to your bucket. That path
is your storage. Set `FALCON_S3_REGION` to the region of the bucket, such as
`us-east-1`. The default is `auto`, and a server that expects another region
refuses every file. The log then has a line with `falcon export s3:`, and the
calls wait.

Telemetry to CallerAPI is described above. It is redacted; the S3 export is
not, because that bucket is yours. With telemetry on, a call goes to the bucket
first and then to CallerAPI. While this host can not reach CallerAPI, the bucket
still gets every call, and only the telemetry waits.

## Business Caller ID

On when `CALLERAPI_API_KEY` is set. `FALCON_BCID=false` turns it off.

Falcon calls `POST /api/bcid/v1/verify` on each screen. The telco is not
charged. The registered business pays 2 credits when it announces the
call.

A spoofed registered brand is a hard reject (`X-Falcon-Block: bcid`).
A verified or unverified name is returned in `bcid_name` and in
`headers_to_set`. Adapters that can inject SIP headers set
`X-Falcon-BCID`, `X-Falcon-BCID-Name`, and `Remote-Party-ID`. The SIP
redirect listener also copies `Remote-Party-ID` and `Call-Info`.

Falcon asks for the calling number as the switch sent it. Ten digits get their
1 when a valid signature names the number with it. `Remote-Party-ID` holds the
number that was asked for.

Do not put a business API key or a publish token on the switch.

## Paid add-ons

The engine, verification, lists, IP intel, dashboard, API, and Business
Caller ID stay free for the telco.

Spam database feed:

```
CALLERAPI_API_KEY=...
FALCON_SPAM_FEED=true
```

Falcon downloads `/api/spam-reports/csv` on a timer. A From number on that
list is a hard reject.

Live reputation:

```
CALLERAPI_API_KEY=...
FALCON_VOICE_FIREWALL=true
```

Falcon calls `/api/lookup/{phone}` on each screen. A spam hit adds score
and flags the call. It does not listen to audio. The audio is the call
bridge and the AI voice analysis above.

## Configuration

See `.env.example`. Every value has a default. Secrets never appear in
`/v1/config`; it shows `set` or empty.

## Security and privacy

Read `SECURITY.md` before the first install. In short: untrusted URLs are
fetched only to public addresses over https with tight caps, the switch is
never held longer than the budget, mutations refuse cross-site form
submissions, the dashboard runs under a strict content security policy, a
missing, short, or example token on a public listen stops startup, raw SIP
has its own short retention, and telemetry never carries the called party.
`SECURITY.md` lists every outbound request.

If Falcon will not start after upgrading, check the log: on a non-loopback
listen it now refuses tokens under 32 characters or example values. Set a
new `FALCON_TOKEN` (`openssl rand -hex 32`) and update the same token in
your switch adapter config. While Falcon is down the adapters fail open, so
calls go through unscreened.

## Releases

A push to `main` adds one to the patch number of the latest tag, tags the
commit, and publishes it. The
[releases page](https://github.com/CallerAPI/Falcon/releases/latest) shows
the current release. It has binaries for linux and darwin on amd64 and arm64, a
`checksums.txt` signed with cosign (keyless, GitHub OIDC), an SBOM per
archive, and multi-arch images at `ghcr.io/callerapi/falcon:<version>`
signed the same way. The release notes carry the verify commands. Pin a
version in production. An install does not update itself.

## Build

```bash
git fetch --tags
make build
```

`make build` stamps the binary with the latest release tag. Set
`VERSION=<release>` to build a different one.

## Ask Falcon: the assistant

The value card is the summary the assistant reads: calls screened, calls
blocked and the percentage, spoofed caller ids stopped leaving your
platform, failed verifications, trap number hits, replayed recordings, voice
scams, customers flagged, and an estimate of the minutes of blocked traffic
you did not carry. It is computed from your own database with no model.
`GET /v1/value?range=24h` returns it.

`Ask Falcon` (top right) opens a chat that answers questions about this
install's data: what was blocked and from whom, which customer to look at
first, which signer is behind the rejects, what to tighten. The model only
sees the value card and the window. It is told to use nothing else and to
never invent a number. Bring your own model or use your CallerAPI key:

```
FALCON_ASSISTANT_PROVIDER=openai          # any OpenAI-compatible chat endpoint
FALCON_ASSISTANT_BASE_URL=https://api.x.ai/v1
FALCON_ASSISTANT_API_KEY=xai-...
FALCON_ASSISTANT_MODEL=grok-3-mini

FALCON_ASSISTANT_PROVIDER=callerapi       # on CALLERAPI_API_KEY, no other setup
```

Without a provider the button is hidden. `POST /v1/assistant` still
answers with the sentence of the value card.

## For AI agents

`AGENTS.md` is a runbook for a coding agent: stand Falcon up in five
minutes, connect a switch, the variables that matter first, how to verify a
change, and the rules that must not be broken. Point your agent at it.

## Trademarks

Falcon and CallerAPI are trademarks of CallerAPI LC. The Apache License
grants the code, not the marks. Run it, fork it, sell services on it; do
not call a fork "Falcon" or imply CallerAPI endorsement. Adopters who agree
to be named are listed in `ADOPTERS.md`.

## License

Apache License 2.0. See `LICENSE`.
