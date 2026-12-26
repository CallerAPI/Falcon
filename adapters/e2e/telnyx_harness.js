#!/usr/bin/env node
// Drive adapters/telnyx/falcon.js the way a Call Control webhook handler
// does, against a live Falcon and a stand-in for the Telnyx API. Webhooks
// are signed with a fresh Ed25519 key exactly as Telnyx signs them. Checks:
//   signature                 good passes; tampered, wrong key, stale, unsigned fail
//   monitor                   never sends a command, even on a deny-listed caller
//   enforce, hard blocks only rejects the deny list, not a score
//   enforce, full             rejects on the score too
//   fail open                 no Falcon, or a failing Telnyx API, leaves the call alone
//   outbound                  hangs up a caller id the customer does not own
//   outcome                   answered and duration reach Falcon at hangup
//   repeats and order         a repeated webhook is not screened or acted on
//                             twice; a late one does not lose the outcome
//   mode setting              Falcon's own FALCON_MODE does not turn enforce on
// Usage: telnyx_harness.js <falcon_url> <deny_number> <clean_number>

const crypto = require('crypto');
const http = require('http');
const path = require('path');

const [url, deny, clean] = process.argv.slice(2);
const token = process.env.FALCON_TOKEN || '';
const base = url.replace(/\/v1\/screen$/, '');
const { create } = require(path.join(__dirname, '..', 'telnyx', 'falcon.js'));

const DEST = '+14155550100';
const PREMIUM = '+19005550100';
// Callers of their own, so velocity from the other harnesses never adds up.
const OWNED = '+13125550142';
const NOT_OWNED = '+13125550157';
const FRESH = ['+13125550163', '+13125550174', '+13125550186', '+13125550191', '+13125550134', '+13125550126', '+13125550117'];

function keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const x = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, publicB64: Buffer.from(x, 'base64url').toString('base64') };
}
const telnyxKey = keypair();
const otherKey = keypair();

function sign(body, key, ts) {
  ts = String(ts || Math.floor(Date.now() / 1000));
  const sig = crypto.sign(null, Buffer.from(ts + '|' + body), key.privateKey).toString('base64');
  return { 'telnyx-signature-ed25519': sig, 'telnyx-timestamp': ts };
}

// The Telnyx API: records every command and answers with `status`.
const commands = [];
let status = 200;
const api = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    commands.push({ path: req.url, auth: req.headers.authorization, body: body ? JSON.parse(body) : null });
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: { result: 'ok' } }));
  });
});

let n = 0;
function event(type, payload, occurredAt) {
  n += 1;
  const leg = payload.call_leg_id || 'tx-e2e-leg-' + process.pid + '-' + n;
  return {
    data: {
      record_type: 'event',
      event_type: type,
      id: crypto.randomUUID(),
      occurred_at: new Date(occurredAt || Date.now()).toISOString(),
      payload: Object.assign({ call_control_id: 'v3:e2e-' + leg, call_leg_id: leg, call_session_id: leg, connection_id: '7267' }, payload),
    },
  };
}
function initiated(from, to, extra) {
  return event('call.initiated', Object.assign({ from, to, direction: 'incoming', state: 'parked' }, extra));
}

async function falcon(pathAndQuery, method, body) {
  const res = await fetch(base + pathAndQuery, {
    method: method || 'GET',
    headers: { 'Content-Type': 'application/json', 'X-Falcon-Token': token },
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

// events returns the events Falcon stored for one leg. Falcon stores an
// event just after it answers the screen, so wait for the first one.
async function events(leg) {
  for (let i = 0; i < 20; i += 1) {
    const found = await falcon('/v1/events?range=1h&q=' + encodeURIComponent(leg));
    const list = ((found && found.data) || []).filter((e) => e.call_id === leg);
    if (list.length) return list;
    await new Promise((r) => setTimeout(r, 50));
  }
  return [];
}

(async () => {
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  const apiBase = 'http://127.0.0.1:' + api.address().port + '/v2';
  const opts = (o) => Object.assign({ falconUrl: url, falconToken: token, telnyxApiKey: 'KEY-e2e', telnyxApiBase: apiBase, telnyxPublicKey: telnyxKey.publicB64 }, o);
  const results = [];
  const check = (label, ok, detail) => results.push({ label, ok, detail });
  const run = async (adapter, ev) => {
    commands.length = 0;
    const out = await adapter.handle(ev);
    return { out, cmds: commands.slice() };
  };

  // signature
  let a = create(opts({}));
  const body = JSON.stringify(initiated(clean, DEST));
  const throws = (fn) => {
    try {
      fn();
      return false;
    } catch (e) {
      return true;
    }
  };
  let parsed = null;
  try {
    parsed = a.verify(body, sign(body, telnyxKey));
  } catch (e) {
    parsed = null;
  }
  check('signature: Telnyx-signed body verifies', parsed && parsed.data.event_type === 'call.initiated');
  check('signature: Buffer body and mixed-case headers verify', !throws(() => {
    const h = sign(body, telnyxKey);
    a.verify(Buffer.from(body), { 'Telnyx-Signature-Ed25519': h['telnyx-signature-ed25519'], 'Telnyx-Timestamp': h['telnyx-timestamp'] });
  }));
  check('signature: tampered body fails', throws(() => a.verify(body.replace(DEST, PREMIUM), sign(body, telnyxKey))));
  check('signature: another key fails', throws(() => a.verify(body, sign(body, otherKey))));
  check('signature: stale timestamp fails', throws(() => a.verify(body, sign(body, telnyxKey, Math.floor(Date.now() / 1000) - 600))));
  check('signature: unsigned fails', throws(() => a.verify(body, {})));

  // monitor: nothing is ever sent to Telnyx
  a = create(opts({ mode: 'monitor' }));
  let r = await run(a, initiated(deny, DEST));
  check('monitor: deny-listed caller is screened', r.out.screened && r.out.result.action === 'reject', JSON.stringify(r.out.result));
  check('monitor: no command sent', r.cmds.length === 0 && !r.out.rejected, JSON.stringify(r.cmds));

  // enforce, hard blocks only (the default in enforce)
  a = create(opts({ mode: 'enforce' }));
  r = await run(a, initiated(deny, DEST));
  const cmd = r.cmds[0] || {};
  check('enforce/hard: deny-listed caller is rejected', r.out.rejected && r.cmds.length === 1, JSON.stringify(r.cmds));
  check('enforce/hard: reject command shape',
    /\/v2\/calls\/v3%3Ae2e-[^/]+\/actions\/reject$/.test(cmd.path || '') && cmd.auth === 'Bearer KEY-e2e' && cmd.body && cmd.body.cause === 'CALL_REJECTED',
    JSON.stringify(cmd));
  r = await run(a, initiated(FRESH[0], PREMIUM));
  check('enforce/hard: score alone passes', r.out.screened && ['challenge', 'reject'].includes(r.out.result.action) && r.cmds.length === 0,
    JSON.stringify([r.out.result && r.out.result.action, r.cmds]));
  r = await run(a, initiated(FRESH[1], DEST, { caller_id_name: 'ACME "Corp"', shaken_stir_attestation: 'A', shaken_stir_validated: true }));
  check('enforce/hard: clean scores the documented 25', r.out.result && r.out.result.risk_score === 25, JSON.stringify(r.out.result));
  check('enforce/hard: clean passes', r.out.screened && r.out.result.action === 'allow' && r.cmds.length === 0, JSON.stringify(r.out.result));
  check('enforce/hard: Telnyx attestation is returned', r.out.telnyx && r.out.telnyx.shaken_stir_attestation === 'A', JSON.stringify(r.out.telnyx));

  // enforce, full scoring
  a = create(opts({ mode: 'enforce', hardBlocksOnly: false }));
  r = await run(a, initiated(FRESH[2], PREMIUM));
  check('enforce/full: score rejects', r.out.rejected && r.cmds.length === 1, JSON.stringify(r.cmds));

  // fail open
  a = create(opts({ mode: 'enforce', falconUrl: 'http://127.0.0.1:1/v1/screen' }));
  r = await run(a, initiated(deny, DEST));
  check('fail open: no Falcon, call left alone', !r.out.screened && !r.out.rejected && r.cmds.length === 0, JSON.stringify(r));
  a = create(opts({ mode: 'enforce' }));
  status = 500;
  r = await run(a, initiated(deny, DEST));
  status = 200;
  check('fail open: failed reject is reported as not rejected', r.out.screened && !r.out.rejected && r.cmds.length === 1, JSON.stringify(r));

  // outbound: only legs with a customer are screened
  await falcon('/v1/customers', 'PUT', { id: 'telnyx-e2e', name: 'Telnyx e2e', dids: [OWNED] });
  const client_state = Buffer.from(JSON.stringify({ customer: 'telnyx-e2e' })).toString('base64');
  a = create(opts({ mode: 'enforce', customerFor: (p, state) => (state ? JSON.parse(state).customer : '') }));
  r = await run(a, initiated(NOT_OWNED, DEST, { direction: 'outgoing', state: 'bridging' }));
  check('outbound: leg without a customer is not screened', !r.out.screened && r.cmds.length === 0, JSON.stringify(r));
  r = await run(a, initiated(NOT_OWNED, DEST, { direction: 'outgoing', state: 'bridging', client_state }));
  check('outbound: caller id not owned is hung up',
    r.out.rejected && r.cmds.length === 1 && /\/actions\/hangup$/.test(r.cmds[0].path),
    JSON.stringify([r.out.result && r.out.result.headers_to_set, r.cmds]));
  r = await run(a, initiated(OWNED, DEST, { direction: 'outgoing', state: 'bridging', client_state }));
  check('outbound: owned caller id passes', r.out.screened && r.cmds.length === 0, JSON.stringify(r));

  // outcome: answered for 7 seconds
  a = create(opts({ mode: 'monitor' }));
  const leg = 'tx-e2e-outcome-' + process.pid;
  const t0 = Date.now();
  await a.handle(initiated(FRESH[3], DEST, { call_leg_id: leg }));
  await events(leg);
  await a.handle(event('call.answered', { call_leg_id: leg, from: FRESH[3], to: DEST }, t0 + 2000));
  await a.handle(event('call.hangup', { call_leg_id: leg, from: FRESH[3], to: DEST, hangup_cause: 'normal_clearing', hangup_source: 'caller' }, t0 + 9000));
  let ev = (await events(leg))[0] || {};
  check('outcome: answered, duration, cause reach Falcon', ev.answered === true && ev.duration_s === 7 && ev.hangup_cause === 'normal_clearing', JSON.stringify(ev));

  // repeats: a second call.initiated after the answer, and a second hangup
  const again = 'tx-e2e-repeat-' + process.pid;
  const first = initiated(FRESH[4], DEST, { call_leg_id: again });
  await a.handle(first);
  await events(again);
  await a.handle(event('call.answered', { call_leg_id: again }, t0 + 2000));
  r = await run(a, first);
  check('repeat: call.initiated is marked duplicate', r.out.duplicate && r.out.screened && r.out.result === null, JSON.stringify(r.out));
  await a.handle(event('call.hangup', { call_leg_id: again, hangup_cause: 'normal_clearing' }, t0 + 9000));
  r = await run(a, event('call.hangup', { call_leg_id: again, hangup_cause: 'timeout' }, t0 + 20000));
  check('repeat: call.hangup is marked duplicate', r.out.duplicate, JSON.stringify(r.out));
  r = await run(a, first);
  check('repeat: call.initiated after the hangup is marked duplicate', r.out.duplicate, JSON.stringify(r.out));
  let evs = await events(again);
  ev = evs[0] || {};
  check('repeat: one screen, answered time kept', evs.length === 1 && ev.answered === true && ev.duration_s === 7 && ev.hangup_cause === 'normal_clearing', JSON.stringify(evs));

  // repeats at the same moment: one screen, one reject, and both callers stop
  a = create(opts({ mode: 'enforce' }));
  const twice = initiated(deny, DEST);
  commands.length = 0;
  const both = await Promise.all([a.handle(twice), a.handle(twice)]);
  evs = await events(twice.data.payload.call_leg_id);
  check('repeat: two at once screen and reject once',
    evs.length === 1 && commands.length === 1 && both.every((o) => o.rejected) && both.filter((o) => o.duplicate).length === 1,
    JSON.stringify([evs.length, commands, both]));

  // order: the hangup overtakes the answer
  a = create(opts({ mode: 'monitor' }));
  const late = 'tx-e2e-late-' + process.pid;
  await a.handle(initiated(FRESH[5], DEST, { call_leg_id: late }));
  await events(late);
  await a.handle(event('call.hangup', { call_leg_id: late, hangup_cause: 'normal_clearing' }, t0 + 9000));
  await a.handle(event('call.answered', { call_leg_id: late }, t0 + 2000));
  ev = (await events(late))[0] || {};
  check('order: answer after hangup corrects the outcome', ev.answered === true && ev.duration_s === 7, JSON.stringify(ev));

  // order: the answer overtakes call.initiated
  const early = 'tx-e2e-early-' + process.pid;
  await a.handle(event('call.answered', { call_leg_id: early }, t0 + 2000));
  r = await run(a, initiated(FRESH[6], DEST, { call_leg_id: early }));
  await events(early);
  await a.handle(event('call.hangup', { call_leg_id: early, hangup_cause: 'normal_clearing' }, t0 + 9000));
  ev = (await events(early))[0] || {};
  check('order: call.initiated after the answer is screened and keeps it', r.out.screened && ev.answered === true && ev.duration_s === 7, JSON.stringify([r.out, ev]));

  // order: the hangup overtakes call.initiated
  a = create(opts({ mode: 'enforce' }));
  const over = 'tx-e2e-over-' + process.pid;
  await a.handle(event('call.hangup', { call_leg_id: over, hangup_cause: 'originator_cancel' }));
  r = await run(a, initiated(deny, DEST, { call_leg_id: over }));
  check('order: call.initiated after the hangup sends nothing', !r.out.screened && r.cmds.length === 0, JSON.stringify(r));

  // the adapter's mode has its own variable
  const saved = { falcon: process.env.FALCON_MODE, telnyx: process.env.FALCON_TELNYX_MODE };
  delete process.env.FALCON_TELNYX_MODE;
  process.env.FALCON_MODE = 'enforce';
  r = await run(create(opts({})), initiated(deny, DEST));
  check('mode: FALCON_MODE does not turn enforce on', r.out.screened && r.cmds.length === 0, JSON.stringify(r));
  process.env.FALCON_TELNYX_MODE = 'enforce';
  r = await run(create(opts({})), initiated(deny, DEST));
  check('mode: FALCON_TELNYX_MODE does', r.out.rejected && r.cmds.length === 1, JSON.stringify(r));
  for (const [name, v] of [['FALCON_MODE', saved.falcon], ['FALCON_TELNYX_MODE', saved.telnyx]]) {
    if (v === undefined) delete process.env[name];
    else process.env[name] = v;
  }

  api.close();
  let ok = true;
  for (const x of results) {
    console.log((x.ok ? 'ok   ' : 'FAIL ') + x.label + (x.ok ? '' : '  [' + x.detail + ']'));
    if (!x.ok) ok = false;
  }
  console.log('telnyx call control adapter:', ok ? 'PASS' : 'FAIL');
  process.exit(ok ? 0 : 1);
})();
