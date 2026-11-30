# eCaptureQ GUI over the v2 stream

Wiring a `--stream-listen` device server to the desktop GUI. The relay exists because
stock eCapture accepts exactly one Origin and the GUI sends another; everything else here
is the ordering that keeps the capture alive while the GUI is restarted.

## Why the relay

Stock eCapture checks the WebSocket `Origin` and only accepts `http://localhost`. The GUI
sends `http://localhost/` (trailing slash), so a direct connect is closed during the
handshake. `ecaptureq_relay.py <listen> <backend>` (in the runner's directory) accepts any
Origin from the GUI and opens the backend with `origin="http://localhost"`, subprotocol
`ecapture.v2`.

Relay filter rule: forward binary frames and the collector/version text frames; a text
frame without `capture_format` still matters (event frames do not carry it) — filtering on
that substring alone dropped every event, which reads exactly like a dead probe. Count
frames on both sides so "no rows" can be split into "no frames" vs "frames ignored".

Second relay job: the stock server accepts **one** client for its lifetime and tears down
the listener when that client disconnects (the process stays alive, `ss` shows nothing). The
relay therefore owns the only backend socket, broadcasts its frames to every connected UI,
and runs `$ECAP_RESTART` only when that backend actually dies. Do not go back to
"restart per client": with two viewers attached the restarts kill each other's stream.

## Run order

1. Patch the apex lib if the inode differs, restart zygote, wait.
2. Pick an interface that has a real address (`rmnet*`/`wlan*`, never `lo`) — enable
   wifi/data and wait if none.
3. `adb forward tcp:<port> tcp:<port>`, then start the device server **detached**:
   `su -M -c 'setsid nohup $DEV_EC tls -b 2 -m text --text-source hook -i $IFACE \
   --stream-listen ws://0.0.0.0:<port>/events </dev/null >/tmp/ecapdev.log 2>&1 &'`.
   Without `setsid nohup` the server dies with the `adb shell` that started it, and every
   GUI restart takes the capture down with it.
4. Wait for the listener (`ss -tln | grep :<port>`), then start the relay, sleep 1, then the
   GUI with `-mode live -data-source ws://127.0.0.1:<relay>/events`. Without `-data-source`
   the GUI sits in mock mode with no source.
5. Cleanup is the reverse: kill relay, `pkill -f $DEV_EC` on device, remove the forward.

Runner: `/home/kali/Desktop/ecap-har/run_ecaptureq_gui.sh`. It re-applies the lib patch on
inode mismatch and tears all of the above down on Ctrl-C. Launch the app with a plain
`adb shell am start` after the GUI is up, not from inside `su -M -c`.

## GUI binary

The packaged `ecaptureq-gui/ecaptureq-gui-linux-amd64` is a symlink into `/tmp` and goes
dangling when `/tmp` is cleared. The runner prefers `GUI_BIN` then
`/home/kali/Desktop/ecaptureq/dist/eCaptureQ`; build with `env -u CC`, never rely on the
symlink.

## Render path (resolved 2026-11-24)

Wire format is protobuf **v2**: `LogEntry.log_type` then `event_payload` =
`Event{capture_format, oneof{text, keylog, pcapng}}`, and every field of interest
(timestamp, pid, pname, payload, direction) lives inside the nested `TextEvent`. The GUI's
generated bindings are the **v1** schema, where Event is flat. Unmarshalling a v2 frame as
v1 succeeds silently — field 2 (`uuid`, a string) swallows the TextEvent — so the mapper
sees an empty payload with no pid and the row never renders. `invalid SDK event header` in
the detail pane was the v1 text branch failing on those bytes.

Fix shape (`internal/app/v2compat.go`, used by `Store.receive`):

- `decodeFrame` parses the envelope by hand (`protowire`), and when the event carries
  `capture_format=TEXT` plus a `TextEvent` re-encodes it with the flat v1 numbers, adds
  `capture_format` at v1 field 12, and rewrites direction `read`/`write` to
  `response`/`request`. Nothing else is translated; heartbeats and run logs are identical
  in both schemas and fall through to the plain v1 unmarshal.
- The mapper's stock-header branch accepts `[ts] PID:n TID:n Comm:x FD:n READ|WRITE (n
  bytes):` and returns the body without the prefix (no parse warning).
- Host comes from the payload's `Host:` header; response rows inherit the last host seen
  for the same `processId` (60 s window) because only requests carry Host and the UUID is
  per event, not per connection.

Do not bump the module to v2 for this: only the pinned v1 gen package exists for the
dependency, and the flat v1 map is what the UI, filters, HAR/XML exporters already speak.

## Detail pane on text rows

Selecting a text row used to hang on "Loading details…". Three stacked causes, all fixed:

- `payloadBytes` threw on an undefined `body` (a request without a captured response has
  an empty part) and the throw happened while the template string was being built, so
  `#tab-content` was never painted and the pane stayed on the previous "loading" HTML.
  `messagePart()` now normalizes `{headers:[], body:''}` and every message accessor goes
  through it.
- `renderDetail` rendered the workspace *summary* (which has no bodies) even after the
  detail record arrived; it now renders `detail.record` when the cached version matches.
- `detailTabs` sent records with `metadata.textKind` to a raw payload tab, so the HTTP view
  never ran. HTTP records now always get request/response tabs.

Server side, `classifyTextHTTP` stores the captured head as `request`/`response`
(`textHTTPMessage`: headers split from body, hex when not UTF-8, status text kept) so the
tables, pretty view and HAR/XML export have content. A message without the header/body
blank line stays `raw` (the tests assert that) and the existing `partial` state is kept.

The pane shows the **raw message** (request/status line, headers, blank line, body) like a
proxy, not a header table: `renderMessage` branches on `metadata.textKind` into
`renderRawHTTPBody`, which normalizes CRLF for display but copies the real bytes; hex and
word-wrap work on the whole message. Keep the header table only for structured captures.

`window.__q` (state/requests/details/isPaged) is a debug hook left in the bundle for exactly
this kind of check.

Fallback that skips the GUI entirely: the fork writes `--harfile` / `--xmlfile` on device,
which is the actual deliverable; the GUI is the viewer.
