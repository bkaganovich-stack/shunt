# A live Shunt interface: proposal

Status: proposal, 14 September 2026. The changes below are not implemented yet. Based on the current `src/web/main.py`, `static/index.html`, `ui.js` and the constraints in `design/BRIEF.md`.

## What changes

Shunt already gets live data: status is polled, speed and logs use SSE, the terminal uses a WebSocket. Static HTML/CSS/JS decide how the interface is delivered, not how interactive it can be. We keep the six sections, both themes and no build step. We develop the overview, the feedback, and the way from a number to its explanation.

## 1. The overview as a working network map — first priority

On desktop the main block takes about two thirds of the width: "Home network → Shunt → Direct / Tunnel". On the right: the active egress, the fallback state and the time of the last update. Under the map: a speed chart for the last 60 seconds and the events of the current session. On a phone the map turns vertical, followed by speed and the egress state; details open on tap.

- Nodes show the confirmed state: active, fallback, unreachable, unknown. A change of state comes with a short colour transition and a text explanation.
- Next to the gateway: incoming and outgoing speed from `/api/speed-stream`. The one-minute history builds up in the browser from the moment the page opens; gaps show as breaks.
- On the branches: shares of connections over the chosen period from `/api/analytics/summary`. The period label is mandatory. These numbers are not current connections, volume or traffic speed. A per-branch speed would need a separate measurement on the server.
- Tapping a branch opens the connections with the matching filter. The jump must not suggest that the current log holds every record from the daily aggregate: its window and limits are shown separately.
- Instead of endlessly running "packets": a calm update of the numbers and a brief highlight of the node that changed. Block sizes are stable, digits are tabular. With reduced motion the transitions are off.

The sources needed already exist: `/api/status`, `/api/speed-stream`, `/api/analytics/summary`, `/api/analytics/series`. The first version of the map needs no new API.

## 2. "Why does this address go here?" — second priority

An address in the connection list opens a side panel about 440 px wide; on a phone, a full-screen panel. At the top: the destination and the time of the check; below, three steps in order: netfilter interception, the kernel's decision, the xray rule and the egress. A link to the matching section lets the user change the rule while keeping the context of the check.

Use the existing `/api/path/to?target=…`: it returns `interception`, `kernel`, `xray`, the resolved addresses and an IPv6 flag. It checks the current configuration and the route to the destination. It must not be passed off as a reconstruction of a past packet or as proof of delivery. An unknown step is shown as unknown, without a green tick. The request runs when the panel opens or on a re-check, not for every row of the table.

## 3. Discovered blocks as a clear queue of decisions

Instead of identical rows: compact states, "awaiting confirmation", "sent to the tunnel", "excluded". A row shows the last check, the result direct and through the tunnel, and the number of confirmations. Details expand in place.

The source is `/api/discovered`: `rows`, `probe`, `schedule`, `last_run`. The confirmation threshold comes from the settings rather than being fixed at 2. If a field is missing, show that the data is missing. The buttons use the existing operations for checking, including and excluding an entry. Settle the granularity first: a check of the whole list must not be labelled as a check of one address if the API runs the whole list.

## 4. Settings with a visible result — together with the first stage

For the profile, the egress and the rules, one sequence:

**Changes pending → Applying → Settings saved → State verified.**

A form's draft is kept apart from the server's state. Background polling does not change the selected server or erase input. During a request only the matching action is disabled. An error stays next to it, the draft is kept, and the request can be retried.

A successful POST means the operation was accepted, not necessarily that the tunnel is ready. After saving, read whatever status is available. If the API cannot confirm the specific setting, or the operation is still running, say "saved, awaiting confirmation" instead of a premature "done". For long operations use the real phases from their status API; do not invent percentages. Offer a rollback only where one is actually supported.

## 5. Egress events — after the main changes

Next to the fallback, a short feed helps: the main egress lost, FPTN switched on, the main egress restored. The first version can record the `/api/status` transitions seen in the current session, labelled "seen at …". The time the browser noticed is not the time of the event on the gateway.

A reliable history across page reloads needs a server-side log of transitions with the time, the previous and new state, and the cause when known. That is separate backend work. Do not reconstruct history by guessing from the current status.

## How to build it without a build step

Plain JS files: a layer for requests and subscriptions, the state of data and drafts, separate functions that update widgets. SVG stays inline; charts use the existing means or light SVG. No new external dependencies.

For each screen, define when its requests start and stop. A visible overview gets speed at the existing rate of once a second; status at the current 5-second interval; daily aggregates every 30 seconds. A hidden tab stops display updates and unneeded subscriptions; coming back requests a fresh snapshot. The heavy `/api/path` diagnostics stay on their own screen and are not added to a global once-a-second loop.

The connection log updates in batches, keeping the scroll position and the selection; there is a pause and a cap on the rows shown. The starting point is no more than 4 DOM updates a second and no more than 500 rows, then a measurement on a real device. This is a target budget, not a confirmed estimate of the load.

Cancel stale requests and ignore late responses meant for the previous screen. A connection error keeps the last snapshot, marked with its age; a zero is never shown in place of an error. After authorization is lost, updates stop. A new shared SSE endpoint is considered only if measurements show it helps; moving the whole interface to WebSocket is not needed.

## Rollout order and acceptance

1. The live map, data freshness and one way of applying settings. Check losing and regaining the connection, the draft surviving polling, an unknown status, and both themes at 1440×900 and 390×844.
2. From a branch to its connections, the explanation panel and the queue of discovered blocks. Check the filters, the actual API responses, IPv6 and missing data.
3. A server-side history of switches, if history beyond the current session is needed; transport optimisation based on measurements.

At every stage, check that navigation does not multiply subscriptions, a late response does not change another screen, an update does not reset focus, and an unreachable server does not look like a normal zero. Checks on the local fixture are backed by load measurements and by real switches between the main and fallback egress on the gateway.
