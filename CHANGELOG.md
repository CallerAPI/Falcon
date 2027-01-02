# Changelog

## Unreleased

Added

- A score per customer, with reasons, from copies of the calls. No call waits
  for it. `falcon cdr FILE` scores a file of call records and ends.
  `POST /v1/calls` takes finished calls. `FALCON_PASSIVE_LISTEN` takes a copy
  of the SIP in HEP version 3. `GET /v1/risk` lists the customers, and the
  `customer_risk` webhook fires when one needs a person. Refusals by other
  networks (SIP 603 Network Blocked, 607, 608) count per customer.
- The score of a customer is right in more cases. Calls to a block of numbers do
  not look like a dialer when their times are cut to the minute or a whole batch
  has one `ended_at`. A dialer with long talks keeps its points on
  `POST /v1/calls`. A live `review` waits until the calls are seven minutes old
  on average, and `act` two minutes, because the first calls that end are the
  short ones. In a copy of the SIP, a call that is answered while the
  caller gives up counts as answered, and a call that gets 401 and never comes
  back is closed within about a minute. `sip_reason` can hold the `Reason`
  header. `falcon cdr` reads more forms of a time, and a spam list with quotes.
- Billed lengths make normal calls look like a recording far less often. Before,
  a minimum of 30 or 60 seconds with smaller steps after it (30/6, 60/6, 30/1,
  60/1) and steps of 10 or 15 seconds did, and a good customer could show `watch`
  or `review` for that. A recording that is longer than the minimum is still
  seen. A bot that always hangs up after exactly 30 or 60 seconds is now seen
  beside long calls too, if the customer also has calls of six seconds or less.
  The README names the limits.
- The score reads a copy of the SIP better. Copies in the wrong order, or a phone
  that sends its credentials with the same `CSeq` number, no longer turn a call
  that rings for more than half a minute into a failed one. Two callers with a
  name and no number no longer share a refusal. A `Reason` header counts in
  capitals and with `Network Blocked`, and the `origid` is found when one
  `Identity` header holds two PASSporTs.
- `falcon cdr` reads times such as `11:00:07 +01:00`, `11:00:07+0100`,
  `10:00:07 UTC` and `1797933607.5`, and lists the same `top_callers` on each run.
  The report says when it leaves out the fifth and later calls to a number.
- Card terminals and alarm panels no longer make a customer look like a dialer
  when the few numbers they call are next to each other or in their own exchange.
- Telemetry carries the bad calling numbers of a customer at `act`, or at
  `review` for five minutes with calls, as hourly counts. No customer name, no
  score, and no called number. A caller ID next to the called number stays here
  too. `FALCON_SHARE=false` turns it off.
- Fewer calling numbers leave in those counts. A number goes out only when its
  own calls are bad: about 25 different numbers called in an hour, at most half
  answered, and short talks. Before, the good numbers of a bad customer or a bad
  carrier trunk went out too. So did ten digits from a switch in Mexico, India,
  or China, as a number of a stranger in North America. Now a number without its
  country code stays here. Save the numbers of your customers with `dids`, and
  the callers that a carrier brought to them stay here as well.
- `POST /v1/calls` skips a call longer than 24 hours. An alert webhook that does
  not answer no longer holds up the score.

Security

- Falcon builds with Go 1.26.10. Its `crypto/x509` rejects certificate
  chains that contain a compromised eMudhra intermediate CA key
  (CVE-2026-111943). A build from source needs Go 1.26.10 or newer.
- Telemetry no longer names your customer. Before, the event of an outbound
  call with a caller ID that the customer does not own held its account ID in
  the reason, and so did an `X-Falcon-Customer` header in the SIP. The headers
  `Authorization` and `Proxy-Authorization` stay here too. Upgrade if you name
  your customers to Falcon, or if the SIP you send it has these headers.
- Telemetry holds the category and the score of a voice check, and no longer its
  summary. Before, an event that went out after the check had a sentence about
  what was said in its reason. On the bridge that was usual for a recorded call,
  because its event waits three minutes for the check. Elsewhere it happened when
  the event had to wait for CallerAPI, or when the check was done within half a
  minute.
- Telemetry redacts every value of a `Diversion` or `History-Info` header,
  and `Referred-By` in its compact form `b`. Before, when one header held
  several values, only one forwarding number was replaced, and the number
  in `b` was sent as it was. A forwarding number in a parameter, such as
  `target` or `phone-context`, was sent too and is now replaced. Upgrade
  if your switch sends these headers.
- Telemetry redacts the parameters of the Request-URI in the same way.
  It also replaces the called number without its country code when more
  digits follow it, as in a Call-ID made of the number and a timestamp.
  Before, both were sent as they were. Upgrade if your switch sends them.
- Telemetry redacts a Request-URI that is not valid SIP, such as one with
  a space in it or with no `SIP/2.0` behind it. In the Request-URI and in
  the forwarding headers it replaces a host that holds seven or more
  digits and is not an IP address. Before, a number there was sent as it
  was. The SIP of one event is cut at 64 KB, the most CallerAPI takes.
- Telemetry redacts the request line when a line of white space stands above
  it, and the first header when a message has no request line. Before, a
  number or the PASSporT there was sent as it was. Only a raw post to
  `/v1/screen` can hold such a message.
- Telemetry redacts a `Remote-Party-ID` with `party=called`. Before, the name of
  your subscriber in it was sent as it was, and so was a number that is not the
  one in `To`. Upgrade if your switch sends this header. It is redacted too when
  it is the first line of a raw post with no request line.
- Telemetry redacts the called number when bytes that are not UTF-8 stand
  between its digits. Before, such a number in a Call-ID, a User-Agent, a
  reason or another SIP header was sent as it was.
- Telemetry redacts a called user that is a name, such as `alice`, also when
  bytes that are not UTF-8 stand between its letters. The hourly counts leave
  out a User-Agent or a signer name with a phone number such as `415-555-0123`
  in it. Before, both were sent as they were.
- Calls taken with `FALCON_SHARE=false` stay out of telemetry for good. Before,
  they went to CallerAPI when sharing was turned on again: the calls with a
  signal and the samples as redacted events, and the clean calls of the last 7
  days in the hourly counts, with the calling number. With S3 variables set, the
  events of calls that were in the bucket stayed here, but the counts went out.
  Now neither does. Calls that still waited for CallerAPI when sharing was turned
  off are not sent later either. The bucket still gets every call. Without a
  bucket, Falcon marks 10,000 of the old calls a minute as done before it sends
  the first new event. One limit stays. In the first hour a reason in the event
  of a new call can still say what its caller did before, such as how many
  numbers it reached. The README names these reasons.
- Upgrade note: Falcon must know that sharing was off. When you update an install
  that has `FALCON_SHARE=false` and want to turn sharing on, start the new
  version once with `FALCON_SHARE=false`, then change it and restart. When you do
  both in one step, the calls from before can still go out.
- A fleet hub with sharing on leaves the calls that other switches copy to it
  out of its hourly counts. Before, they were in these counts, with the calling
  number, also those of a switch with `FALCON_SHARE=false`. The calls of a switch
  that shares were counted twice, by the switch and by the hub. Update the hub.
  Not changed: a switch scores a caller with what it did on all switches, and a
  reason in an event that the hub or a member shares can say it. See Fleet in
  the README.

Changed

- On a listen address other than loopback, Falcon refuses to start when
  `FALCON_TOKEN` is shorter than 32 characters or is an example value.
  `.env.example` ships with an empty token, and the Docker examples
  publish port 8090 on `127.0.0.1` only.
- Upgrade note: an install built from the earlier example should set a new
  token (`openssl rand -hex 32`), update the switch adapter and any
  dashboard bookmark to match, and publish port 8090 as
  `127.0.0.1:8090:8090` or on a private address only.
- If Falcon will not start after upgrading, check the log: on a
  non-loopback listen it now refuses tokens under 32 characters or example
  values. Set a new `FALCON_TOKEN` (`openssl rand -hex 32`) and update the
  same token in your switch adapter config. While Falcon is down the
  adapters fail open, so calls go through unscreened.
- The IP intel add-on is now titled Telecom IP abuse list in Settings,
  Add-ons and GET /v1/modules. Match on its id, ip_intel, which does not
  change. Reason codes, settings keys and CSV columns do not change.
- In `/v1/events.csv` and in `events.csv` of the traceback zip, a text cell
  that a spreadsheet would run as a formula now starts with an apostrophe.
  A script that reads these files must allow for it. `events.json` does not
  change.
- Falcon stores the calls of 50 milliseconds together, and writes its
  database through to the disk every few seconds, not after every call. A
  normal stop stores every call. A crash of Falcon loses the calls of the
  last moment: up to 26 at 400 calls per second in our test, more while
  the disk is slow. A power loss or a crash of the operating system can
  lose what was saved since the last write to the disk: calls, and also
  rules, customers and settings. The file stays intact.
- The call bridge no longer waits for the database before it sends a
  carried call on or answers it. If Falcon crashes in the moment a carried
  call is answered, the next start may not know that call and can not hang
  it up. The switch's own RTP timeout then ends it, so keep it on.
- Upgrade note: the first start builds new indexes over all stored calls. That
  took 11 to 14 seconds per million calls in our test on two cores, and takes
  longer on a slow disk. Falcon does not answer until it is done, and the
  adapters let calls through.
- Leave free disk space beside the database. `falcon.db-wal` grows while
  the dashboard or an export reads many calls, and is emptied a few
  seconds after.
- Upgrade note: the fleet monitoring file moved from Prometheus 2.54.1 to
  3.17.0. To roll back, use Prometheus 2.55.1, not lower.

Fixed

- A normal stop waits for the calls that are still being screened, in SIP
  redirect mode and on the call bridge. They are stored and the switch gets the
  right answer. Before, such a call could be lost. In redirect mode a call that
  had to be rejected could get `302` over TCP, and got no answer over UDP. A
  call that comes in after the stop can still get no answer. The wait is now
  long enough for a long `FALCON_SIP_TIMEOUT` too. Before, it ended after 3
  seconds on the bridge and after 10 in redirect mode. The README says how long
  Docker must wait then.
- `falcon demo swap` works in a folder with `#` or `%` in its name. Before, a
  `#` left the demo without calls, and no error said so.
- A program that reads the database for a long time, such as a backup, no longer
  makes new calls wait up to 5 seconds to be stored, again and again. While it
  reads, `falcon.db-wal` grows, and after a minute the log says so.
- The hourly clean-up deletes every recording that is too old. Before, it deleted
  at most 1,000 recordings of the call bridge and 1,000 voice clips an hour, so
  with more than that they stayed past the retention time.
- The filter for calls with a recording answers fast when many voice clips are
  stored. With 200,000 clips it took more than 20 seconds in our test, now less
  than one. The first start after the upgrade adds an index for it, which took
  0.2 seconds with 200,000 clips.
- When the database did not take the row of a carried call at its start, the
  bridge writes it at the end of the call. Before, the call was missing in the
  figures of its route.
- A live voice verdict that arrives before its call is stored is linked to that
  call. Before, it had no call, and no customer.
- Demo mode: a change of the profile while a page is open can not stop Falcon.
- Live reputation keeps the plus of a caller ID with ten digits. Before, Falcon
  took it off, so such a number from abroad looked the same as a North American
  number without the 1. A trunk that puts a plus in front of ten national
  digits is now read as abroad: send the country code, or no plus.
- Number check: a file has two minutes to reach Falcon, and two minutes to go
  on to CallerAPI. Before, each step was cut after 30 seconds, so a big file
  on a slow line did not arrive.
- Number check: the page names the reason when a file is refused: it took longer
  than two minutes, or it is larger than 32 MB. Before, a slow file got "choose a
  file", and a large one went to CallerAPI, which refused it for 1 credit. A
  large file is no longer written to the disk first. When a proxy in front of
  Falcon refuses the file, the page shows its status, not a JSON error, and it
  does not take a page of the proxy for imported numbers.
- The page no longer takes a page of a proxy, such as a login page, for an
  answer of Falcon. Before, it could say that a number is blocked or that a
  setting is saved when the request never reached Falcon.
- The Block and Allow buttons of an opened call work again after an error.
  Before, they stayed off until you opened the call again.
- The page closes its live stream when you leave it. Before, a browser could keep
  the stream of each visit, and on the sixth visit in one tab a click did
  nothing for some seconds.
- Number check: a page of a proxy between Falcon and CallerAPI is an error, with
  a clear text. Before, `/v1/numbercheck/schedule` passed it on with a 200, and
  Falcon logged a change of the schedule that was not saved.
- The dashboard fits on a phone held upright. Before, Threats, Rules and Settings
  were wider than the screen, a message such as the answer to an import was
  mostly outside it, and some buttons, such as Save levels, could not be reached.
- The long forms in Settings, Threats and Rules fit on a tablet, a small laptop
  and a phone held sideways. Before, Save of the call bridge and Add route could
  be out of reach, and the value of a new rule had almost no width.
- An opened call shows a transcript that got ready while you were on another
  page. Before, you had to open the call again to see it.
- A call stands once in the list of calls. Before, it could stand there twice
  when the live stream was slower than the list.
- A call that comes in while the list of calls loads stays in the list. Before,
  it was gone until the next load.
- The list of calls follows the last filter and the last search. Before, it
  ignored a click or a search while it was loading, so it could show the calls
  of the filter or the number before.
- The list of calls gets the calls that come while its live stream is not open,
  for example while Falcon restarts behind a proxy. Before, they were missing
  until the next load, and after a 502 of the proxy no new call came at all. You
  keep your place in the list, unless 500 calls or more came in the meantime.
  `GET /v1/events` takes `after`, an event `id`, for that.
- The list of calls gets every call of a burst. Before, about 100 calls or more
  at the same moment could lose some of them until the next load. Falcon ends
  the `GET /v1/stream` of a client that is more than 1,024 messages behind, and
  the page then asks for the rest.
- With `Recorded`, `False answers` or a search on, a call shows as soon as it has
  its recording, its transcript or its mark. Before, it showed after the next
  load. `GET /v1/stream` sends a message of the type `fas` for a false answer.
- An opened call shows a longer transcript from your switch, and the reason of a
  scam recording, at once. Before, you could have to open the call again.
- A new deny rule blocks at once, also after many reads that were cut off. A page
  that you leave while it loads cuts off a read, and so does a switch that does
  not wait for the answer. Before, such a read could in rare cases keep a
  connection to the database on its old state until the next restart. Then a call
  from a number that you had just denied could pass, the list of calls and the
  Overview could stay without new calls, and the `-wal` file of the database
  grew with each call. Falcon 0.9.65 to 0.9.143 have this fault.
- Falcon now has SQLite 3.54.1. SQLite before 3.51.3 had a rare fault that could
  damage a database such as Falcon's (https://sqlite.org/wal.html, section 11).
- A recording that you start at the moment its transcript gets ready plays on.
  The transcript shows at the end of the recording. A paused one keeps its
  place.
- The bar at the top fits in windows from 821 to 960 px wide. Before, the time
  range and `Ask Falcon` could be cut off.
- Number check: every import costs 1 credit per number, also for a number that
  you imported before. The page said that only new numbers cost a credit. Now
  it says the same as the README. The price did not change.
- Number check: the README now says that a file with no numbers, or one that
  CallerAPI cannot read, costs 1 credit. The price did not change. Settings,
  Add-ons names the price in the same words as the page.
- The hourly clean-up works in steps of 1,000 calls and stores new calls in
  between, until nothing expired is left. It does not read again what it has
  blanked. Before, it had one minute for all of it, and new calls waited to
  be stored until it was done. With 1,440,000 expired calls, one hour at 400
  per second, it deleted none in our test, new calls waited up to 62 seconds,
  and some were not stored. With many stored calls a lower rate can reach the
  minute too. If a `falcon janitor` line in your log ends with `context
  deadline exceeded`, expired calls are still in the database, and the first
  clean-up after the upgrade deletes them.
- What you saved in Settings stays in force when a call runs out of time, for
  example because CallerAPI is slow and `FALCON_VOICE_FIREWALL` is on. Before,
  such a call could not read it, and the start values then counted for all calls
  for 5 seconds, again and again while the calls stayed slow. With monitor mode
  saved and `FALCON_MODE` at `enforce`, the default, Falcon rejected calls in that
  time. The saved retention fell back too, so the hourly clean-up could delete
  calls that you want to keep longer than `FALCON_RETENTION_DAYS`. Falcon now
  stops at the start when it can not read the saved settings, as it does for the
  rules.
- A save in Settings is no longer undone by a call that read the values at the
  same moment. Before, the old mode could come back for 5 seconds, or longer
  while calls had no time to read. Of two saves at the same moment one could be
  lost for good. Now both stay, and a save that fails changes nothing.
- A failed read no longer puts the start values in place of your alert settings.
  Before, the next save could then delete the webhook address. Now the page shows
  the error. An alert that is not sent for this reason says so.
- A call that has no time to read your customers right after you edit them finds
  the new list. Before, it found none, so a caller ID that the customer does not
  own could pass.
- Two scripts that save different alert settings with `PUT /v1/alerts/settings`
  at the same moment no longer undo each other.
- A failed read of the database no longer makes the telemetry skip the hourly
  counts that wait after an outage, or send an hour twice.
- The start log names monitor mode also when you saved it in Settings.
- The call bridge stores a hangup of the caller as ended by the caller,
  also when it reads the BYE before the ACK. Before, such a call could be
  stored as ended by Falcon. The far end now gets one BYE for it, not two,
  and the caller gets none.
- A BYE ends a bridged call only when its tags fit the call. Before, the
  Call-ID was enough. A proxy that rings two phones can pass on a BYE from
  the phone that lost.
- When the far end sends a BYE while it still rings, the caller gets `480`
  and the call is stored as ended by the callee. Before, the caller sometimes
  got `503`, which makes a switch try its next vendor, or the call was stored
  as failed.
- When a proxy rings two phones and both answer, the bridge hangs up the
  second one. Before, that phone got no ACK and no BYE and stayed up until it
  gave up by itself.
- A bridged call to a ring group of ten or more phones goes through. Before,
  the caller got `503` as soon as the tenth phone rang, and the phones rang on.
- A far end that hangs up before the ACK of Falcon gets no BYE after its own.
- When the far end hangs up at the moment Falcon ends the call too, the caller
  gets one BYE, not two.
- A call that the caller cancels just before the `200` of Falcon has no
  connect time in its row any more.
- The call bridge carries calls that reach it over TCP. Before, each of them
  got `503` with `X-Falcon-Bridge: outbound-failed` when Falcon listened on
  `0.0.0.0`. On one fixed address, the second leg went back to the caller or
  to another switch that was connected. Falcon now opens a TCP connection to
  the far end, from the address it listens on, so the switch must accept TCP
  from Falcon. If it does not connect in 5 seconds, the switch gets the `503`.
  The `Contact` of Falcon now says `transport=tcp`. Without it, FreeSWITCH
  sent the ACK and the BYE of such a call over UDP.
- Over TCP, a hangup that Falcon answers with `200` ends the other leg. Before,
  7 of 4,146 did not in our test, and the other leg stayed up as long as it
  sent audio.
- A TCP peer that no longer reads or sends does not keep Falcon from stopping.
- A stop of Falcon hangs up all bridged calls at once. Before, each caller
  that had not sent its ACK held up the calls after it for 5 seconds, and a
  call that came in at that moment could keep Falcon from stopping.
- A new call no longer waits while Falcon reads its own statistics or
  stores other calls. The alert check every minute, the dashboard, and the
  exports have a database connection of their own, and so have the reads
  for a call. Before, every call waited for them, and a switch lets a call
  through unscreened after 2 seconds.
- The Overview opens faster. With 15 minutes of calls at 200 per second it
  took 6 to 8 seconds while calls came in, and now 0.6 in our test. It
  counts from one index and no longer opens every call of the window. A
  longer range with more calls takes longer.
- The alert check that runs every minute took 3 seconds with the same calls
  and now takes about 0.3 in our test. It reads all calls of a customer only
  when that customer has enough rejected calls to reach the limit. That is
  15 with the default settings. With large customers of that kind the check
  took 0.7 to 2 seconds. It takes longer when the calls must come from the
  disk. The alert for a customer with many rejected calls looks at every
  customer. Before, it looked at the 200 with the most calls.
- In the `customer_reject_rate` webhook, `distinct_callees` is the count of
  different called numbers. Before, it held the count of different calling
  numbers. Check any limit that your platform sets on this field.
- A call without a called number, such as one to `urn:service:sos`, no longer
  counts as one more called number. That goes for `distinct_callees` in the
  webhook and in `GET /v1/customers/{id}`, for the callers on the Overview and
  in Threats, and for `caller_fanout`, which could come one number early. In a
  fleet, update the hub too.
- A traceback request finds a call when the switch sent the calling or the
  called number as ten digits or with `011`, and a call from a number abroad
  that has ten digits. Before, the answer said that there is no record of the
  call. The answer shows the number as the call log has it when the request
  names it in another form, and the pack holds each form. An answer that is
  already written does not change: if it says that there is no record, log the
  request again while the call is still in the database.
- A traceback request without a called number names the call nearest to its
  time, also when the caller made more than 50 calls in the window. Before,
  Falcon looked only at the newest 50, so the answer could name a later call and
  the wrong upstream. If you sent an answer to a request without a called number,
  log the request again while the call is still in the database. If the new
  answer names another call, the first answer was wrong.
- A traceback request finds a call when the switch put a vendor prefix in front
  of the called number in `To`, as FreeSWITCH and Asterisk do. Before, the answer
  said that there is no record of the call. The answer shows the number with the
  prefix.
- When a number in the call log has another form than in the traceback request,
  the Overview says to look at the INVITE before you send the answer.
- The traceback pack answers with an error when the search fails. Before, it was
  an empty pack.
- The pack of a traceback case holds the calls that the case found, also when
  the number has more than 5,000 calls in the window. Before, the pack stopped at
  the newest 5,000, so the INVITE of the call in the answer could be missing. It
  was also missing when that call came exactly at the end of the window. The
  answer was right. `pack_url` is now `/v1/traceback.zip?case=` with the id of
  the case. A link with `number=`, `from`, and `to` still works.
- `number=` of `/v1/events` and of the traceback pack takes a number that is
  typed with spaces. Before, it looked for each part as a number of its own. It
  also takes brackets, dashes, and a plus that is not written as `%2B` in the
  link. Before, these found no calls, and the pack was empty.
- `PUT /v1/alerts/settings` refuses an `alert_customer_reject_pct` below 0 or
  above 100000, like the other limits. Before, a negative value turned the
  customer alert off without an error. To turn it off, set 0. If a negative
  value is saved, alert settings can not be saved until you change it. Settings,
  Alerts now has a field for it, or send `{"alert_customer_reject_pct": 0}`.
- The Overview counts signers faster when many certificates have no name. With
  300 such signers and 180,000 calls that took 0.7 to 0.8 seconds, and now 0.3
  to 0.4 in our test. With names nothing changes.
- The Overview lists the customers that spoof caller IDs in a fixed order,
  the one with the most numbers first. Before, the order was random. The
  page shows eight lines, so with more of them a customer could be gone
  after a refresh and back after the next.
- The Blocked and Flagged filters of Calls, `verdict=allowed` in
  `/v1/events`, and the hourly counts read only the calls of their window.
  Before, they went through every call of that kind in the database.
- A flagged call no longer makes Falcon read every call of the last hour to
  count the voice samples it took.
- One calling number that calls very often no longer slows the screening of the
  other callers. Before, Falcon counted the last hour of a number again for each
  of its calls. When one number had many calls, all calls could wait so long that
  the switch let them through without an answer. Upgrade if a few numbers make
  many of your calls. When a number has 1,000 calls or more in the hour, Falcon
  now counts them every 10 seconds or less often. Then `caller_fanout` and the
  other four signals of that number do not see its newest calls.
- The calls of such a number no longer wait each time it is counted again. They
  get the last count until the new one is there. Before, with a million calls in
  the hour, they waited for seconds at each count, and the SIP redirect listener
  had no room for some calls of other numbers. The first count after a start
  still makes them wait.
- An alert fires once per hour for each key, also when many calls bring it
  at the same moment or the database is slow. Before, a slow webhook got
  one copy per call.
- The `outbound_spoof` webhook names the stored event in `event_id`. It
  was always 0.
- The caller ID alert no longer reads the headers of an answer after the
  call bridge has it. The bridge adds a header when it does not carry a
  call (bridge full, no SDP in the INVITE, or shutting down), and Go can
  stop a program that reads and writes one map at the same moment. We
  found this with the race detector, not in a running Falcon.
- Falcon now builds with Go 1.26.10. It refuses certificate chains
  through the compromised eMudhra intermediate CAs (disclosed
  2026-10-20). Falcon 0.9.48 and earlier use Go 1.23 and do not refuse
  them. This affects every HTTPS call, which includes the calls to the
  CallerAPI API.
- Upgrade note: replace every Falcon binary and image with this release.
  To build from source, use Go 1.26.10 or a later 1.26 release, or Go
  1.27.3 or later.
- A fleet hub or member refuses to start when `FALCON_FLEET_TOKEN` is
  shorter than 32 characters or is an example value. This applies on any
  listen address. Upgrade note: a fleet that uses the README example value
  must rotate it. Generate one value with `openssl rand -hex 32` on the
  hub and set the same value on every member. A hub or member with a weak
  fleet token will not start until then.
- Asterisk adapter: safer example contexts. Allowed calls continue to an
  inbound context (`falcon-allowed-inbound`, or `from-pstn` in the new
  `extensions_freepbx.conf`). Call outcomes are reported by a hangup
  handler, so they also arrive after the call moves to another context.
  The ARI app needs `FALCON_ARI_CONTEXT` and does not start without it.
  If you copied the earlier example, follow "Upgrade from an earlier
  example" in `adapters/README.md`.
- README, Call bridge: a saved customer list alone does not reject a
  caller ID that the customer does not own. The switch must also send
  `X-Falcon-Customer`. The setup steps now say so, and what to check
  before you send it.
- A customer can hide its caller ID. When From is anonymous, the caller ID
  check reads the number in `P-Asserted-Identity`. Before, the check
  rejected every hidden call. It still rejects one with no number there.
- A hidden caller ID no longer scores as a mismatch with the number in
  `P-Asserted-Identity` or `Remote-Party-ID`. Before, such a call was
  flagged, and the default profile could challenge or reject it.
- When the caller ID check rejects a hidden call, the reason names the
  number from `P-Asserted-Identity`. The webhook does not change.
- A hidden caller ID no longer gets `caller_fanout` or the other four
  signals from the last hour of the calling number. Before, all callers
  that hide their number with the same word counted as one caller, so
  ordinary hidden calls were flagged.
- A `From` with a host and no user part, such as `<sip:10.0.0.5>`, is a call
  with no caller ID. FreeSWITCH and Cisco gateways send it. Before, Falcon made
  a caller of the host, so all calls of a gateway were one caller. Each call
  with a number in `P-Asserted-Identity` was flagged as a mismatch, and the
  caller ID check rejected it. An address could look like a phone number and
  went out with telemetry as one. The same goes for `P-Asserted-Identity` and
  `Remote-Party-ID`. Calls shows such a caller as `unknown`, and the Overview
  puts these calls in one row.
- Upgrade note: such a call with no number in `P-Asserted-Identity` now scores
  like any hidden call. It gets the 25 points of `anonymous_from_no_pai` from
  the first call on, and not `caller_fanout` from about the 31st. With the
  default settings that flags it, and with other signals it can reach
  `challenge`.
- Upgrade note: a number rule saved for such a host, for example a block of
  `10005`, no longer matches these calls. Delete that rule. To block a gateway,
  add a rule for its address.
- A signed call that hides its caller ID and has no number in
  `P-Asserted-Identity` gets `No-TN-Validation`, because there is no number to
  compare with the signed one. Before, it failed with a word such as
  `anonymous` in From, although networks remove the asserted number of a
  private call. With no user part in From it passed, also with a signature
  copied from another call. A forged, old, untrusted or revoked signature
  still fails.
- Upgrade note: such a call gets the 10 points of `shaken_unverifiable`, not
  the 45 of `shaken_verify_failed`. With no user part in From it got none.
- A signature counts only for the called number it names. Before, a caller ID
  copied with its signature to a call for any other number passed for 60
  seconds. Now such a call gets `No-TN-Validation`. A signature with no time
  (`iat`) fails, and so does one with no calling number (`orig`) when the call
  shows a caller ID. Before, both passed, and one with no time never got old.
- Upgrade note: a signed call that was forwarded, or whose called number was
  changed before the switch asked Falcon, looks the same as such a copy. It
  now gets the 10 points of `shaken_unverifiable`. Before, it got none. A
  missing country code or a tech prefix makes no difference.
- A signed emergency call passes when the Request-URI has `911`, `112` or an
  address of the `urn:service:sos` family, such as `urn:service:sos.police`, in
  small or capital letters. They all count as the same, whatever `To` says.
  Behind FreeSWITCH, a service address in the Request-URI counts only when `To`
  has one too, or `911` or `112`, because FreeSWITCH sends such a call to the user
  of `To`. A signature for an emergency service counts for a name or for another
  short number, such as `988`, only when `To` names an emergency service.
- Upgrade note: another emergency number, such as `999`, does not count as the
  same. A call to it with the service address signed gets the 10 points of
  `shaken_unverifiable`. Before, it got none.
- Upgrade note: `911` and `112` in the Request-URI are never read as an
  extension. A signed call to an extension with one of these numbers, with the
  signed number only in `To`, gets the 10 points of `shaken_unverifiable`.
  Before, it got none, and neither did a signature copied to a call to `911`.
- Upgrade note: behind FreeSWITCH, a call to a service address with a name, a
  host or another short number in `To` gets the 10 points of
  `shaken_unverifiable`. Before, it got none.
- The FreeSWITCH adapter hands over a `urn:` address in `To` as the caller sent
  it. So a signed emergency call passes with any name in `To`, also one with an
  `@`, and a service address only in `To` counts as it does behind Kamailio: a
  call to a name or a short number passes, also with a copied signature. Copy the
  new `falcon.lua` to get this. With the older file, such calls get 10 points.
- A signature for a number or for an emergency service no longer passes for a
  name that holds its digits, such as `alice911`, or for a name with the number as
  its password. An honest call with a password behind the number passes, and so
  does one with `%2B` in place of the plus. Both are read in `From` too, where
  such a call failed the check. Ten digits with a password still do not match a
  signed number with a 1 in front.
- Upgrade note: a signed call to an account name with the number in front, such as
  `14155550100-pbx`, gets the 10 points of `shaken_unverifiable`. Before, it got
  none.
- Upgrade note: a caller ID such as `alice:+14155550123` is the name `alice`.
  With a signature for that number, the check fails. Before, it passed.
- Only the address at the start of the Request-URI counts. Before, a number in a
  parameter of a `urn:` address counted too.
- The OpenSIPS adapter `falcon.cfg` sends `<null>` for a Request-URI that OpenSIPS
  can not read, as Kamailio before 6.0 does. Copy the new file to get this.
  Upgrade note: a `urn:` address with the word `service` in capital letters is one
  of them, so such a call gets the 10 points of `shaken_unverifiable`.
  `falcon_async.cfg` did not change, because OpenSIPS drops such a call there
  before it asks Falcon.
- The called number of a call to `urn:service:sos` is empty behind FreeSWITCH
  too. Before, it was `urnservicesos` or the name in `To`. When `To` has only a
  host, Falcon stores the number of the Request-URI, and never an IP address.
- On the call bridge, a signature counts for the number that Falcon calls. A
  signed call to `911`, or to a number with a national zero, passes behind a tech
  prefix too.
- Upgrade note: on the call bridge, `To` counts only when the Request-URI has no
  user part. A signed call to an extension or a name, with the signed number only
  in `To`, gets the 10 points of `shaken_unverifiable`.
- Kamailio before 6.0 sends `<null>` for a Request-URI that it can not read. The
  number in `To` does not count for such a call, because the caller can write
  such an address and `forward()` still sends the call there.
- When `To` has `urn:service:sos` and the Request-URI has only a host, Falcon no
  longer stores the digits of the host as the called number.
- A caller ID with ten digits matches a signature for the same number with a 1
  in front. Before, such a call failed the check and the default profile
  rejected it. Ten digits in `From` and eleven in `P-Asserted-Identity` or
  `Remote-Party-ID`, or the other way round, are no mismatch any more. Your
  rules and the spam list find such a caller too. With a plus, ten digits are a
  number abroad and still do not match.
- Business Caller ID and live reputation are asked for the number with its 1 when
  a valid signature names a caller with ten digits. Before, Business Caller ID
  was asked for a number abroad, and most of these signed calls were rejected
  with `bcid_spoofed`. Without a valid signature, Falcon asks for the digits as
  the switch sent them. `Remote-Party-ID` holds the number that was asked for.
- Ten digits with `phone-context=+1` are read as a number without its 1. Any
  other `phone-context` counts only in the address that Falcon reads, and not in
  a second one in the same header.
- A listed Mexican caller is found on the spam list when the switch sends the
  old form, with a 1 between 52 and the ten digits. The list holds the number
  without that 1. Before, such a call passed `FALCON_SPAM_FEED`, and
  `POST /v1/calls` and `falcon cdr -spam-list` did not count it as listed.
  Falcon still shows and stores the number as sent.
- A hidden caller ID with a parameter, such as `<sip:anonymous;x=y@host>`, is
  read as hidden.
- Falcon reads the caller behind a hidden caller ID from `Remote-Party-ID` when
  `P-Asserted-Identity` names none. Cisco IOS sends only `Remote-Party-ID` by
  default, and Asterisk does with `send_rpid=yes`. Before, such a call got the 25
  points of `anonymous_from_no_pai`. With no signature that flagged it. The caller
  ID check rejected it for a customer that the switch names. Now that check reads
  the number there, so a call that it rejected can pass. As with
  `P-Asserted-Identity`, Falcon takes the word of the switch for this header. A
  `Remote-Party-ID` with `party=called` is not the caller, also when one header
  holds both parties with a comma between them.
- The Kamailio, OpenSIPS, FreeSWITCH and Asterisk ARI adapters send
  `Remote-Party-ID` when a call has no `P-Asserted-Identity`. Before, only the
  Asterisk AGI script sent it. Copy the adapter file again to get this. Such a
  call that shows another number in `From` then gets the 20 points of
  `from_rpid_mismatch`, as on the call bridge.
- One number in both `P-Asserted-Identity` and `Remote-Party-ID` counts once.
  Cisco Unified CM sends both headers by default, and Asterisk does with
  `send_pai=yes` and `send_rpid=yes`. Before, a call with another number or an
  account name in `From` got the 35 points of `from_pai_mismatch` and the 20 of
  `from_rpid_mismatch`. Now it gets only the 35, so it scores 20 points lower.
  With no signature and the default settings it was a `challenge` at 70, which the
  inbound Asterisk AGI example and the SIP redirect listener drop, and is a `flag`
  at 50.
  The call bridge and a raw post get the same scores. With
  `FALCON_BRIDGE_CARRY=suspicious`, the default, the bridge carried and recorded
  such a call. Now it answers `503`, and the switch takes the next carrier. The
  other adapters send only one of these headers, so nothing changes there. Two
  different numbers still count both.
- A `<` that does not close, or an empty first header, no longer keeps Falcon
  from reading which party a `Remote-Party-ID` names.
- `GET /v1/risk` and the `customer_risk` webhook say `unknown` for calls with no
  caller ID. Before, they showed an empty number. Calls of a caller with the name
  `unknown` are in the same entry.
- The Asterisk ARI app starts on Python 3. Before, it ended at once, because the
  `ari` package does not import there. It now needs only `websocket-client`. Copy
  `falcon_ari.py` and install `requirements-ari.txt` again.
- The ARI example in `extensions.conf` continues a call when the ARI app is not
  running. Before, Asterisk rejected every such call. If you copied it, replace
  the `Hangup()` after `Stasis` as `adapters/README.md` says.
- Upgrade note: if your switch removes `P-Asserted-Identity` from peers you do
  not trust, make it remove `Remote-Party-ID` from them too.
- Upgrade note: a word such as `anonymous` in `P-Asserted-Identity` does not count
  as a caller any more. A hidden call with such a word gets the 25 points of
  `anonymous_from_no_pai`, the same as without the header. With no signature it
  scores 40 and not 15, and the default settings flag it. When `From` shows a
  number, such a word is no mismatch any more, also in `Remote-Party-ID`.
- The score of a customer from a copy of the SIP does not read the address in
  `From: <sip:198.51.100.20>` as a phone number. Before, a customer that hides its
  caller ID in this way could get up to 30 points for caller IDs that can not
  exist.
- Technical details of a call show a dash at "Signed caller ID matches" for every
  hidden caller, also when the signature fails for another reason. A signature
  that names no caller shows a cross there.
- The alert for a repeated recording says `unknown` when the call has no caller ID.
- Falcon reads the caller from `From`, `P-Asserted-Identity` and
  `Remote-Party-ID` the way SIP switches do, also with an unusual display name
  or parameter. A header with broken quotes or brackets that leaves a choice
  between two addresses is read as a hidden caller ID.
- Falcon reads the number when `P-Asserted-Identity` holds a name and then a
  `tel:` value, as an IMS core writes it (RFC 3325, 3GPP TS 24.229). Before, it
  read only the name. A call that showed its own number got the 35 points of
  `from_pai_mismatch`, and a valid signature counted as failed, which together
  rejected it. A hidden caller ID of a customer that the switch names was
  rejected too. A first value with a number still counts itself. The Kamailio and
  OpenSIPS adapters now send the second header too when the first one has a name
  and the second one a `tel:` number. When a display name in one of them has
  broken quotes, they send only the first header, as before. Copy the adapter file
  again to get this.
- The dashboard offers no block or allow rule for a caller without a digit,
  such as `anonymous`. Such a rule could not be saved.
- The fleet hub no longer sends its members counts for hidden callers. A member
  on 0.9.84 or older counted them as one caller.

- The bridge logs less from the SIP library. A line keeps only the
  transport, the local address, the network, the method, the duration,
  and an error category. It holds no numbers, SIP headers, or error text.
  A message that does not parse, a request or response that cannot be
  handled, and a failed error reply each write one fixed line at most
  every 10 seconds per transport. The next line gives the count it
  suppressed.
- A SIP response that matches no call is counted and not logged.
- Telemetry posts are split by size. One post holds up to 100 events and
  4 MB, and large calls go out in several posts. The hourly counts are split
  in the same way. A Call-ID, a User-Agent, and the name of a sending tool or
  a signer in the hourly counts are cut to the 255 bytes CallerAPI keeps. The
  text of a reason is cut to 1,024 bytes. Falcon logs and skips an event that
  CallerAPI refuses as too large. What Falcon stores does not change.
- Each file of the S3 export has its own name. Before, files written in the
  same second had the same name, and the later one replaced the earlier one. A
  bucket without versioning may miss calls from busy times, with more than 100
  calls in 30 seconds, and calls that waited for the end of an outage. The name
  still starts with the time and now has a random part before `.jsonl`.
- The S3 export works with a server that checks the signed path of a file.
  Before, Falcon signed the `=` in `dt=` and `hour=` as it is and not as `%3D`,
  so such a server refused every file and the calls waited. The log then has
  `falcon export s3:` with `403 Forbidden` every 30 seconds. We tested SeaweedFS
  4.59, MinIO (source of 12 February 2026) and Versity S3 Gateway 1.12.0. Each
  refused every file before and takes them now.
- Upgrade note: the calls that waited go to the bucket after the first start,
  up to 5,000 every 30 seconds. In our test 12,499 calls took one minute and 125
  files. The folder is the hour of the upload, and `received_at` in each line is
  the time of the call. Calls older than `FALCON_RETENTION_DAYS` (default 30) are
  gone. Calls older than `FALCON_RAW_SIP_RETENTION_DAYS` (default 7) come without
  the SIP message.
- Upgrade note: with telemetry on, the redacted events of these calls go to
  CallerAPI too, and take longer when CallerAPI asks Falcon to slow down. With
  `FALCON_SHARE=false` nothing goes to CallerAPI.
- The S3 export does not wait for CallerAPI any more. Before, with telemetry on
  and CallerAPI out of reach, the bucket got the first 100 calls again and again
  and no others. When CallerAPI asked Falcon to slow down, up to 100 calls were
  in the bucket twice after each wait. Now each call goes to the bucket once, and
  only the telemetry waits. `FALCON_SHARE=false` is not needed for that any more.
- Upgrade note: calls that 0.9.106 or older exported are not written again. Up to
  100 calls that were in the bucket and still waited for CallerAPI are written
  once more, and the copies of older versions stay in the bucket. So count each
  `id` once in files from before the upgrade and in the first ones after it.
  Later, the calls of a file, up to 100, are written again only when the file is
  stored and Falcon can not note it, for example when Falcon stops in that moment
  or the answer of the bucket is lost.
- `FALCON_S3_PREFIX` can hold a space, a plus, a percent sign, a question mark or
  a letter with an accent. A slash at its end is left out. MinIO refused every
  file with `falcon/`.
- `/metrics` has three new counters: `falcon_sip_datagrams_dropped_total`
  (datagrams that the input check drops before parsing),
  `falcon_sip_parse_failures_total` (messages that do not parse, also the
  ones not logged), and `falcon_sip_unhandled_responses_total`.
- Note on the SIP library update in 0.9.45: the library now closes a TCP
  connection on any framing error. When a switch sends many calls on one
  TCP connection, such an error can drop the calls in flight on it.

- The call bridge ends both sides of a call whose far end hangs up right
  after it answers. Before, Falcon could stop with a nil pointer error and
  drop every call it carried. When the far end had rung first, Falcon kept
  running, but the caller stayed up for 32 seconds with nobody on the
  line. Upgrade if you run `FALCON_SIP_MODE=bridge`.
- A stop of Falcon or a cancel of the caller while a far end answers no
  longer leaves that far end up. That now also holds for a far end that
  answers Falcon's CANCEL with `481`, such as FreeSWITCH. It stayed up for
  32 seconds.

- Restart cleanup waits for the SIP socket. In 0.9.43 it sent its BYEs
  before sipgo served the socket, so sipgo tried to bind port 5060 again
  and every BYE failed. A saved call now stays until the switch confirms
  a BYE on every leg, or until it is older than the longest call.

- A crash no longer leaves calls up. Falcon saves each bridged call when
  its far end answers and deletes it when the call ends. On the next
  start it sends BYE on both legs of every call that a crash or a kill
  left up, so the switch stops billing it.
- A call to a number that one of your customers owns is inbound for that
  customer, also when the bridge sends it back to the switch. Before, it
  was labeled outbound. The customer reject alert and the Overview count
  only the calls a customer sends.

- A loop ends at once. When the switch sends Falcon's own call back,
  Falcon refuses the copy with 482 and also cancels its own call, so the
  switch stops trying its other carriers. Before, each carrier delivered
  the call back to Falcon in turn.
- A call that passes Falcon twice, out from a customer and back in to a
  DID route with a Send to address, is carried. Before, Falcon refused
  the second leg as a loop.
- A call that the bridge sends back to the switch is outbound when no
  customer owns the caller. Before, it was inbound.

- The bridge carries INVITEs larger than 1300 bytes. A signed INVITE with
  an Identity header often is. Before, Falcon read it but could not send
  leg B ("size of packet larger than MTU"), so the switch got 503 and the
  call failed.
- The bridge setup guide in the README now covers outbound calls, inbound
  DID calls, a test, and the common failures. It named the wrong page for
  customer numbers: the page is Rules, Your customers.

Added

- Telnyx Call Control adapter (`adapters/telnyx/falcon.js`), a Node module
  with no dependencies for the webhook handler. Verifies the Ed25519
  signature, screens `call.initiated`, rejects hard blocks before answer
  in `enforce` (`FALCON_TELNYX_MODE`, `monitor` by default), hangs up
  outbound caller ids a customer does not own, reports the outcome at
  hangup, and handles repeated and out of order webhooks. Tested with a
  Node harness against a live Falcon and a stand-in Telnyx API. The
  adapters README also covers Telnyx SIP connections into your own switch:
  enable SHAKEN/STIR, set the ANI format to `+E.164`, run the carrier
  profile.
- Every-call mode for the bridge. `FALCON_BRIDGE_CARRY=all`, or Settings,
  Call bridge, Carry: Every call, carries every call that is not a hard
  block, like a PBX. Falcon hears and records each one. A hard block in
  enforce mode still gets 603. Past the bridge capacity, a call gets 503
  and the switch routes it as before.
- Falcon decides the direction of each call: what the switch
  says in `X-Falcon-Direction`, else a named customer, else a calling
  number that one of your customers owns is outbound for that customer.
  Any other call is inbound. Before, a call without a direction was always
  inbound, and the bridge never had one. `X-Falcon-Customer` names the
  customer on bridged calls. `FALCON_SIP_DIRECTION` (auto) can fix one
  direction.

- Call bridge. `FALCON_SIP_MODE=bridge` makes the SIP listener a native
  back-to-back user agent. Add Falcon to the switch as a carrier and as a
  customer. A clean call gets 503 before any answer, so the switch routes
  it to the next vendor. A challenge, or a reject in monitor mode, is
  carried back to the switch with its audio. No Asterisk is needed.
- The bridge does not create FAS. It never answers the caller before the
  far end answers. A hangup on either side ends both legs. A cancel goes
  through. Silent calls end after `FALCON_RTP_TIMEOUT`. Shutdown hangs up
  every carried call.
- Vendor routes. A tech prefix names a vendor. Falcon strips it and sends
  the call back to the switch or to the vendor. Threats, Vendors shows the
  answers and the false answers per vendor.
- FAS guard. Falcon hears ringback, busy, intercept tones, and dead air
  after a vendor answers a bridged call. `monitor` (default) records and
  alerts. `enforce` holds the answer until a person speaks and fails a
  false answer back to the switch with 480.
- Recordings. Each bridged call is a stereo WAV, the caller on the left and
  the callee on the right. The call view plays it with the transcript.
- Transcripts split by speaker. Both voice providers transcribe each
  channel and put the turns on one timeline.
- A new dashboard with five pages: Overview, Calls, Threats, Rules, and
  Settings. The Overview shows the protection state, calls screened,
  blocked, flagged, the latency Falcon adds, and the items that need a
  decision, each with the one action that settles it.
- `GET /v1/overview`, `POST /v1/insights/dismiss`, `GET /v1/recordings/{id}.wav`,
  `GET /v1/vendors`, `/v1/routes`, `GET /v1/modules`, and `/v1/numbercheck/*`.
- Event filters `verdict`, `recorded`, `fas`, and `bridged`. Events carry
  `latency_us` and `held`.
- Protection mode and the FAS mode are runtime settings. No restart.
- The adapter e2e runs the bridge binary: 603 for a denied caller, 503 for
  a clean one.
- FCC autopilot. Rules, Upstream carriers lists the carriers that send you
  calls. Every 6 hours Falcon checks each one against the Robocall
  Mitigation Database and FCC orders. `monitor` (default) alerts and puts
  the upstream on the Overview. `enforce` adds deny rules for its addresses
  and signer codes, and removes them when the order is lifted. A block needs
  the RMD number or FRN. A name match only warns. The list comes from
  CallerAPI for installs that share or carry a key, or from
  `FALCON_FCC_FILE`. Matching runs on the host.
- `GET|POST /v1/upstreams`, `DELETE /v1/upstreams/{id}`, `GET /v1/compliance`,
  and the `fcc_mode` setting.
- Traceback requests. Threats, Tracebacks logs a request with the calling
  number, the called number, and the call time. Falcon finds the call,
  names the upstream, writes the answer, and shows the 24-hour clock on the
  Overview. `GET|POST /v1/tracebacks` and `/v1/tracebacks/{id}`.
- Threats, Upstreams: traffic, blocks, and traceback cases per upstream for
  one month, with the FCC standing. `GET /v1/upstreams/report` and
  `report.csv`.

Changed

- Telemetry follows `FALCON_SHARE` only. The dashboard shows the state and
  cannot change it. Demo mode never shares.
- Add-ons are built in. Number check, live reputation, the spam list, the
  IP fraud list, Business Caller ID, the bridge, the FAS guard, and AI voice
  are listed in Settings with the variable that turns each on.
- Suspects rank numbers with the most flagged calls first. A number Falcon
  already rejects on every call is no longer suggested for a block.
- The demo inserts its calls in time order and uses only the reason codes
  the engine emits.
- The demo uses fictional carriers, addresses from the RFC 5737
  documentation ranges, and fictional phone numbers. `examples/ipintel.csv`
  and the demo IP intel tables hold only fictional rows.
- Telemetry events carry `event_id`, the local event id. CallerAPI stores
  an event once per install and id, so a batch that is sent again after a
  timeout is not counted twice.
- Telemetry waits as long as CallerAPI asks with `Retry-After`. After a
  failure with no `Retry-After`, the wait doubles from 30 seconds up to 15
  minutes, with jitter. Before, an install retried every 30 seconds.
- An install with a CallerAPI key gets the network feed and the FCC list
  without sharing. Falcon sends the key with both requests. Before, a
  keyed install that did not share got neither.
- The Asterisk adapter reads `FALCON_URL` and `FALCON_TOKEN` from channel
  variables first, so one Asterisk can screen for several Falcon installs.
- Telemetry sends less. A call with a signal is still an event. A clean
  inbound call is counted once an hour per verified signer, sending tool,
  calling number with 3 or more calls, and install. One clean call in 20 is
  still sent in full as a sample (`FALCON_SHARE_CLEAN_EVERY`). A clean
  outbound call is never sent. On a carrier ingress most calls are clean,
  so most of the traffic is gone.

Removed

- The plugin catalog, the plugin SDK, and `FALCON_PLUGINS`,
  `FALCON_PLUGIN_REFRESH`, and `FALCON_PLUGIN_BUDGET`. Falcon does not load
  or run code from a catalog.
- The ConnexCS adapters, their harness, and their docs.
- The telemetry checkbox in the dashboard.

Fixed

- The image starts on a `/data` volume. `/data` now belongs to `nonroot`,
  and the image sets `FALCON_DB_PATH=/data/falcon.db`. Before, SQLite could
  not create the database on a new volume, and `docker compose up`
  restarted in a loop.
- The README Docker steps set `FALCON_VERSION`, which `docker-compose.yml`
  requires, and show how to run the published image.
- `AGENTS.md` says which adapters report the outcome at hangup. It no
  longer says that each adapter is under 100 lines.
- Every adapter forwards the SIP `Content-Type`. The FreeSWITCH adapter
  also sends the offer. Before, the adapters sent no `Content-Type`, so
  every call they screened got the `invite_no_sdp` reason.
- A request with no `Content-Type` and no body no longer gets
  `invite_no_sdp`. Falcon can not tell a missing offer from a missing
  field, so an older adapter stops adding 5 points to every call.
- The adapter e2e builds Falcon with the release version, from `VERSION`
  or the latest public tag. It also checks that every adapter sends
  `Content-Type`.
- An upstream name that ends with a period, such as `Example Inc.`, no
  longer shows two periods in the traceback views and on the Overview.
- The docs and build messages no longer name an old release. `make build`
  reads the latest release tag, and `make -s version` prints it for
  `FALCON_VERSION`. A test fails when a doc names a release number.

## 0.9.x patches

Added

- A bridge plugin is catalog data that names a core API. Falcon does not
  run plugin code. Secrets stay on the host. A new plugin that uses an
  existing core API does not need a Falcon release.

- ConnexCS route transcription posts to `POST /v1/voice/transcript`
  from `adapters/connexcs/falcon-transcript.js`. Falcon stores the text
  and scores it. The script does not score.

- A traffic event has a Transcript tab. It shows the voice score and
  whether the verdict is spam. A call that was not listened to says so.
  Search matches words in the transcript. A scam verdict adds a
  `voice_scam` reason marked evidence. It does not change the INVITE score.

- Numbers is its own page. It ranks calling numbers by score and shows
  the reasons that produced the score, heaviest first. Traffic stays the
  call list. Direction is its own column there. Decision, verification,
  direction, and search still stack.

- An enabled dashboard plugin shows on existing installs at the next
  catalog refresh. No Falcon upgrade is required. A feed or live plugin
  still runs only after a grant. The Plugins page also shows the spam
  database feed and the voice firewall.

- Number check can recheck a saved list on a schedule. The page sets the
  interval, the days, the hours, and the timezone. Each recheck costs 1
  credit per number.

- Number check accepts a file. Falcon sends the file to CallerAPI. CallerAPI
  reads numbers from CSV, spreadsheets, PDF, JSON, and plain text. The file
  does not need a fixed column. Each new number costs 1 credit. The page
  lists the inventory, with flagged numbers first.

- A plugin page is HTML Falcon fetches with the API key and shows on its
  own host. The browser does not load a CallerAPI frame, and the page
  does not use a ticket or a third-party cookie. A partner URL on a
  private or link-local address is refused.

- Plugin pages. A `view` plugin does not run on the INVITE path. `surface`
  `native` is a table or stats that Falcon draws. `surface` `iframe` is a
  page on the CallerAPI host. A frame on another host is refused. The
  operator search is the only number that page receives.

- Plugin catalog. Falcon loads granted plugins from CallerAPI on a timer.
  A plugin that stays inside `sdk` fields does not need a new Falcon binary.
  The called number, the raw SIP message, and the Identity header are not
  fields. Feed matches stay local. Live checks share `FALCON_PLUGIN_BUDGET`
  and fail open. `FALCON_PLUGINS=false` turns the catalog off.

- `FALCON_MODE=monitor` records the real decision and tells the switch to
  continue. `X-Falcon-Monitor` names the action that was not enforced.
- Release check against the public Falcon tag. One alert per new tag.
  `FALCON_UPDATE_CHECK=false` turns it off. Falcon does not install the release.
- Fleet hub: members push events and pull one deny list and the other
  switches' caller counts. The spare switch is another member. Nothing on
  this path runs during INVITE scoring except a memory read.
- Fleet Grafana dashboard and Prometheus scrape under `monitoring/`.
  `PROMETHEUS_RETENTION` sets how long the samples stay on disk (default
  30 days). `FALCON_METRICS_TOKEN` is the scrape credential. `GET /metrics`
  still accepts `FALCON_TOKEN` when the metrics token is empty.
- `FALCON_PROFILE=carrier` for class 4 and wholesale ingress: velocity
  rules off, scores only flag, hard blocks still reject. The trunk defaults
  rejected a normal call center CLI within its first hour.
- Live voice verdicts: `POST /v1/voice/verdict` receives the CallerAPI live
  filter webhook, verifies the HMAC with the account key, ties the verdict
  to the screened INVITE by Call-ID, keeps the worst score, shows it in the
  event drawer, and pages `voice_scam` with `live: true` and a suggested
  action. Falcon never hears the audio.
- ConnexCS: `MODE` (`monitor` default, `enforce`), `ENFORCE_HARD_BLOCKS_ONLY`,
  `ADD_HEADERS` off by default, Timeout Action `200 OK`, and a ConneXML
  template that forks audio to the CallerAPI live filter.
- Kamailio and OpenSIPS asynchronous routes (`falcon_async.cfg`) that
  suspend the transaction while Falcon answers.
- Real Asterisk 20 and real FreeSWITCH 1.10 containers in CI, next to the
  real Kamailio and OpenSIPS ones.

- SIP redirect listener (`FALCON_SIP_LISTEN`, `FALCON_SIP_PEERS`,
  `FALCON_SIP_REDIRECT_HOST`, `FALCON_SIP_TIMEOUT`). Falcon answers INVITE
  over UDP and TCP with 302 to continue or 603 to drop, 200 to OPTIONS,
  and drops peers outside the allowlist. For switches with no script hook.
- OpenSIPS 3.x adapter (`adapters/opensips/falcon.cfg`), tested against a
  real OpenSIPS 3.6 container.
- ConnexCS ScriptForge App (`adapters/connexcs/falcon.js`), tested with a
  Node harness.
- Adapter platform matrix in `adapters/README.md`.
- `adapters/e2e/run.sh` runs every adapter against a Falcon with a token,
  so an adapter that drops the token fails the build.

Fixed

- ConnexCS ScriptForge read keys the Raw Data does not have. The source
  address was the ConnexCS script server, the User-Agent was empty, and
  every call showed `missing_identity` and no signer. The script now reads
  `params.si`, `params.sp`, `params.userAgent`, `callid`, and
  `stir_shaken`.
- `signing` on `/v1/screen`: a switch that signs after the screen sends the
  attestation and the certificate URL. Falcon names the signer from the
  certificate and does not charge `missing_identity`. The event shows
  `switch signs`. The signing does not go into telemetry.
- Telemetry drained 100 events per 30 s and nothing more, so a carrier
  ingress fell behind for the life of the process. One tick now drains up
  to 50 batches and stops at the first failure.
- Asterisk dialplan patterns were `_X.`, which does not match an E.164
  destination with a plus. Calls to `+1...` got 404 before the AGI ran.
  Now `_[+0-9]X.`. The AGI files are shipped executable.
- FreeSWITCH adapter logs a warning when Falcon gives no decision instead
  of allowing silently.
- FreeSWITCH adapter used a `mod_curl` grammar that does not exist.
  `headers` prints response headers; request headers are `append_headers`
  and the type is `content-type`. With a token set, every screen failed
  open. The body is now percent-encoded, so quotes and `%` in a display
  name survive `mod_curl`'s split and decode. The fallback JSON encoder
  now escapes quotes and control characters.
- Kamailio adapter: `httpcon` (not `connection`), a `{}` seed and a
  `headers` object for `jansson_set`, unquoted `$var(falcon)` for
  `jansson_get`, and `http_client_query` with a header block so the token
  is sent. `http_connect` cannot add headers.
- `source_ip` with a port (`203.0.113.9:5060`, what Asterisk
  `CHANNEL(pjsip,remote_addr)` returns) made every IP intel and IP rule
  lookup miss. The port is stripped.
- Data race in the outbound spoof test. Telemetry redaction: From is
  scrubbed when it contains the called digits as a run.

## 0.9.0

First release under the Falcon name. Formerly sipari.

Added

- STIR/SHAKEN verification: x5u fetch, ES256 signature, chain to the STI-PA
  trusted CA list, STI-PA CRL, iat freshness, orig and dest claims, signer
  SPC from the TNAuthList extension. Per-call budget with background cache
  warming. `X-Falcon-Verstat` and `X-Falcon-Signer` headers.
- Telecom IP intel table: CSV of CIDR blocks with provider and risk, from a
  file, a URL, or both. `X-Falcon-Provider` header.
- Allow and deny rules on numbers, IPs or CIDRs, and signer SPCs, with
  optional expiry.
- Operator API: filtered events with cursors, CSV export, stats with a dense
  timeseries, histogram, parties by signer, provider, or IP, rules, SSE
  stream, reload, redacted config, Prometheus metrics.
- Retention janitor with separate windows for decisions and raw SIP,
  editable at runtime.
- Value card on the Overview and `GET /v1/value`: what Falcon blocked,
  computed locally, no model. "Ask Falcon" assistant on a BYOK
  OpenAI-compatible model or the CallerAPI key.
- `AGENTS.md` runbook for coding agents, `NOTICE`, `ADOPTERS.md`.
- Outbound screening: customers and their numbers, `caller_id_not_owned`
  hard reject with an immediate webhook, per-customer reject alerts.
- Call outcomes (`POST /v1/outcome`) and behaviour rules: fan-out,
  sequential dialing, low answer rate, short calls, honeypot hits.
- Honeypot rules for unassigned numbers and prefixes.
- Voice sampling on triggers within a budget, repeat-recording and
  monologue detection on the host, transcription and classification
  through an OpenAI-compatible provider or the CallerAPI scan API,
  transcripts kept local, `voice_scam` and `repeat_recording` webhooks.
- Network reputation feed: scores per signer SPC and per SIP fingerprint
  from every sharing install, pulled hourly, corroboration by default,
  `FALCON_REPUTATION_ENFORCE` for hard rejects on strong signer scores.
- SIP fingerprints on every event: the sending tool's habits, never a
  party. Searchable, groupable, shared.
- Signed install identity (Ed25519) on telemetry and feed requests.
- STI-PA CA list JWS verification with same-origin signer, expiry, and
  sequence rollback checks; optional pin and root file.
- Webhook alerts with runtime thresholds, an audit log of every change,
  and a traceback pack export.
- Fuzz targets for the SIP parser, the redactor, and the fingerprinter.
- Telemetry to CallerAPI, on by default, opt out with `FALCON_SHARE=false`
  or the System view. The called party is replaced with `REDACTED`
  everywhere, forwarding numbers too, the PASSporT and SDP are removed, and
  a keyed per-install hash stands in for the called number. Replaces the
  consent box and `FALCON_CLOUD_INGEST`.
- SSRF-safe certificate fetching with public-only destinations, redirect
  re-validation, and an outbound fetch limiter. Strict CSP and security
  headers. Cross-site mutation guard. Startup refuses an open listen on a
  public interface. `SECURITY.md`.
- Dashboard rewrite: seven views, live tail, drawer with decoded PASSporT and
  verification checklist, quick allow and deny, tuning with what-if
  thresholds, system status.

Changed

- Module path `github.com/callerapi/falcon`. Binary `falcon`. Environment
  prefix `FALCON_`. Switch headers `X-Falcon-*`. Ingest path
  `/api/falcon/v1/ingest`.
- Events store verstat, signer, provider, the verification result, and a unix
  time column. Existing databases migrate on first start.
