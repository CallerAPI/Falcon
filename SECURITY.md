# Security

Falcon runs inside carrier networks next to the switch. This page states what
it trusts, what it refuses, what leaves the host, and how to run it safely.
Read it before the first install. Send findings to security@callerapi.com.

## Threat model

Falcon reads SIP requests that strangers wrote. Every header is hostile input.
The switch that sends them is trusted. The operator's dashboard is trusted
after authentication. Nothing else is.

| Input | Source | Trust |
| --- | --- | --- |
| SIP message body and headers | Any caller on the public network | None |
| `x5u` certificate URL inside the PASSporT | The signer, or an attacker | None |
| `source_ip`, `switch` fields | The switch adapter | Trusted |
| Dashboard and API calls | Holder of the token or dashboard password | Trusted |
| STI-PA trust list and CRL | Public iconectiv endpoints over TLS | Trusted for content, see Known limits |
| IP intel table | Operator file or operator URL | Trusted |

## What Falcon refuses

**Outbound fetches from untrusted URLs.** The `x5u` is the only URL Falcon
follows that an outsider chose. Before a packet leaves the host, the URL must
be `https`, carry no credentials, and name no `localhost`, `.local`,
`.internal`, or literal private address. At dial time the resolved address is
checked again against loopback, RFC 1918, link-local, carrier NAT
(100.64/10), cloud metadata (169.254/16), multicast, documentation, and
reserved ranges, so DNS rebinding fails. Redirects are re-validated and capped
at two. Environment proxies are ignored. Compression is off. The body is
capped at 64 KB. Chains are capped at eight certificates. Fetches are bounded
to 32 in flight and 50 new per second. A burst of unique `x5u` values yields
`No-TN-Validation`, never a flood from your network.

**Holding the switch.** A cold certificate fetch returns after the budget
(400 ms by default) and completes in the background. Verification never adds
more than the budget to a call. Parse failures fail open and the switch
continues.

**Oversized input.** Screened messages are capped at 64 KB
(`FALCON_MAX_BODY_BYTES`). Rule bodies at 4 KB. Settings at 1 KB. Request
headers at 64 KB. Read and idle timeouts are set. The event stream is the one
response that stays open on purpose.

**Cross-site mutation.** A browser attaches Basic credentials to a form
submission from any origin. Mutations refuse the content types a form can
send (`urlencoded`, `multipart`, `text/plain`, or none). JSON and
`application/sip` need a CORS preflight the dashboard never grants. The
`?token=` query form authorises reads only, so a token that lands in a log or
a referrer cannot change rules.

**Script injection in the dashboard.** Every value is escaped before it is
placed in the page. The Content Security Policy allows scripts from the host
only and forbids framing. No third-party script, font, or image is loaded.

**Running open by accident.** On a listen address other than loopback,
startup stops when `FALCON_TOKEN` is shorter than 32 characters or is an
example value. An empty token passes there only with
`FALCON_ALLOW_OPEN=true`. The Docker examples publish port 8090 on
`127.0.0.1` only. The SIP
listener has no token: a `FALCON_SIP_LISTEN` off loopback with an empty
`FALCON_SIP_PEERS` stops startup, and a request from a peer outside the
list gets no reply at all, so Falcon cannot be used as a reflector.

**The call bridge.** The bridge answers the same peer list only. It opens
RTP ports for a call it carries and closes them when the call ends. A
recording is served only to an authenticated operator, and a stored path
that leaves the recordings folder is refused.

**SQL injection.** Every query is parameterised. Column names in aggregate
queries come from a fixed list.

## What leaves the host

Settings shows which add-ons are on. In full:

| Destination | When | What |
| --- | --- | --- |
| `authenticate-api.iconectiv.com` | Every 6 hours (roots), every hour (CRL) | A GET. Nothing about your traffic. Off with `FALCON_SHAKEN_CA_URL=off` and a PEM file. |
| The `x5u` host of each signer | On the first sight of a certificate URL, then hourly | A GET for the certificate. The signer learns that some verifier fetched their certificate. This is inherent to STIR/SHAKEN verification and every verification service does it. Nothing about the called party is sent. |
| `api.callerapi.com` (feed) | Hourly | A signed GET for the network reputation feed. Nothing about your traffic; the signature carries the install id and a timestamp. Off with `FALCON_REPUTATION=false`. |
| Your voice provider | Per sampled clip, within the budget, and per bridged recording | The audio and the calling number. Only with `FALCON_VOICE_PROVIDER` set. The transcript comes back and stays here. |
| `api.callerapi.com` (number check) | When the operator opens the list, imports a file, or saves the schedule | The file the operator imports and the schedule. Only with a key. |
| Your alert webhook | When an alert fires | The alert title, detail, install id, and version. Only if you set one. |
| Your IP intel URL | On the refresh timer | A GET. Only if you set one. |
| `api.callerapi.com` (feed) | On the refresh timer | A GET for the spam list. Only with a key and `FALCON_SPAM_FEED=true`. |
| `api.callerapi.com` (live lookup) | Per screened INVITE | The calling number. Only with a key and `FALCON_VOICE_FIREWALL=true`. |
| `api.callerapi.com` (BCID verify) | Per screened INVITE | The calling number, the called number, and an optional in-band assertion. Only with a key and `FALCON_BCID=true` (the default). Off with `FALCON_BCID=false`. |
| `api.callerapi.com` (telemetry) | Every 30 seconds, up to 15 minutes apart after a failure. Hourly counts once an hour. | Calls with a signal as redacted events, and one clean call in 20 as a sample. Clean inbound calls as hourly counts per verified signer, sending tool, calling number with 3 or more calls, and install, with no called number. Bad calling numbers of a customer, or of a carrier that sends you calls, at `act` or at `review` for five minutes, as hourly counts with the times of the first and the last call, without its name, its score, or a called number. Each event carries its local event id: decision, score, reasons, calling number, source IP, User-Agent, signer, verification result, SIP headers with the called party replaced by `REDACTED`, no `Identity` header, no SDP, no recordings, no transcripts. On by default. Off with `FALCON_SHARE=false`. Never in demo mode. See the README section "Telemetry". |
| `api.callerapi.com` (FCC list) | Every 6 hours | A signed GET for the FCC standing of every provider. Nothing about your upstreams is sent. Matching runs on this host. Off with `FALCON_FCC=false`. |
| Your S3 endpoint | Every 30 seconds | Screened events as JSONL, unredacted. Only with your credentials. |

An optional release check GETs `https://api.github.com/repos/CallerAPI/Falcon/releases/latest`.
The request carries the running version in the User-Agent and nothing about
calls. One alert fires per new tag. Falcon does not download the release.
`FALCON_UPDATE_CHECK=false` turns the check off.

A fleet hub is different. `FALCON_FLEET_URL` is an address you configure.
Members copy screened events, including the called number, to that hub so
one dashboard can show every switch. That copy stays on your network. It
is not the CallerAPI telemetry path. Leave `FALCON_FLEET_URL` empty and
nothing is copied.

Nothing else. No crash reporting.

### Telemetry redaction

The called party is the operator's subscriber. Before an event leaves the
host, `internal/share` replaces the called number with `REDACTED` in the
`to` field, the Request-URI, the `To`, `P-Called-Party-ID`, `Diversion`,
`History-Info`, `Referred-By`, and `Target-Dialog` headers including display
names, and then removes any remaining digit run that holds the same last
seven digits from every other header, the Call-ID, and reason text. The
`Identity` header is removed because the PASSporT carries the called number
in its `dest` claim; the verification booleans are sent instead. The SDP
body is dropped. A calling number equal to the called number is redacted
too. A keyed hash of the called number replaces it, with a per-install
random key that is never sent.

Tests in `internal/share` assert that the full number, the national form,
the last seven digits, the display name, the PASSporT, and the SDP are
absent from the shared payload.

## Data at rest

Events live in one SQLite file at `FALCON_DB_PATH`. The raw SIP message is
the one field with subscriber numbers in the clear. It has its own retention
(7 days by default) and is scrubbed while the decision row stays for the full
window (30 days by default). Both are editable at runtime. Set
`FALCON_STORE_RAW_SIP=false` to never write it.

Protect the file like you protect CDRs: a dedicated user, `0600`, an
encrypted volume where policy asks for it. Falcon does not encrypt at rest on
its own.

Audio clips are analysed in memory and not written to disk by Falcon. The
adapters record to a temporary file and delete it after upload. Transcripts
are stored in `voice_samples` under the same retention and protection as
events and are never shared.

Logs name no phone numbers.

## Hardening checklist

1. Set `FALCON_TOKEN` to a long random value. Set `FALCON_DASHBOARD_PASSWORD`.
2. Listen on loopback or a management VLAN. Put TLS in front for the
   dashboard (a reverse proxy). Falcon speaks plain HTTP to the switch on
   purpose so the adapter path stays simple; keep that path on a private
   network.
3. Leave `FALCON_SHAKEN_ALLOW_HTTP` off. It is lab mode and it logs when on.
4. Decide retention with your DPO. Shorten raw SIP first.
5. Decide on telemetry with your DPO. It is on by default, and
   `FALCON_SHARE=false` turns it off. Telemetry sends a keyed hash in place
   of the called number, and the key never leaves the host. With a CallerAPI
   key, Business Caller ID sends the calling and called numbers of each
   screened INVITE. `FALCON_BCID=false` turns it off. On a switch that
   screens or scores outbound calls the calling number is your customer's. If
   your contracts do not allow sharing it, turn telemetry off there.
6. Run as a non-root user. The container image is distroless and runs as
   `nonroot`.
7. Pin a version. Read the changelog before upgrading.
8. Set `FALCON_METRICS_TOKEN` and give that value to Prometheus as
   `Authorization: Bearer`. Do not put `FALCON_TOKEN` on the scraper.

## Known limits

- The STI-PA CA list JWS is verified against the certificate the list names,
  which must come from the STI-PA host, name the STI-PA, and be within its
  validity period; expiry and sequence rollback are checked. Without
  `FALCON_SHAKEN_PA_PIN` or `FALCON_SHAKEN_PA_ROOT_FILE` the binding to the
  STI-PA is by origin and name, not by a pinned key. Set one of them where
  policy asks for it.
- The network feed scores are built from telemetry other installs sent.
  Installs are identified by a signed key and rate limited, and a score
  needs several independent installs before it can move a call past flag,
  but a determined actor with many installs could try to shape a score.
  Reputation never rejects on its own unless the operator turns enforce on.
- Falcon does not sign calls and does not manage certificates or SPC tokens.
  It verifies.
- There is no built-in TLS listener. Use a reverse proxy for the dashboard.
- The `source_ip` field is trusted from the adapter. A compromised switch can
  lie to Falcon about where a call came from.

## Reporting

Email security@callerapi.com. Include the version, the configuration with
secrets removed, and a reproduction. We answer within two business days and
credit reporters in the changelog unless asked not to.
