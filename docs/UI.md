# Shunt UI

The approved mockup, implemented without a build step: the existing `index.html`, `ui.css`, `ui-model.js` and `ui.js`. No npm, bundlers, CDN, web fonts or new runtime dependencies. The Python API and the packaging are unchanged: the existing mechanism copies the whole static directory.

## Navigation

| Section | Tabs |
| --- | --- |
| Overview | Map of how connections are split, current profile, egress and discovered destinations |
| Routing | Lists (geo databases, subscriptions), manual rules, found by probing |
| Egress | Active egress, VPN servers, Proxy |
| Home network | Devices and groups, DNS and protection, inbound access, router connection |
| Diagnostics | Network path, analytics, logs |
| System | Resources, updates, automation (scheduler, notifications), settings and terminal |

Old direct links still work. Canonical links look like `#routing/rules`. Back/Forward work; the old `#profile` opens the profile dialog. On a phone, the bottom navigation and the "More" menu open all six sections.

The existing forms and handlers are reused. Manual rules are gathered into a table with search, filters and an explicit save. Unsaved rules and the selected profile survive moving between sections; a status refresh does not reset the profile selection. The browser warns when a tab with a draft is closed.

## Data

- The chart shows shares of **connections**, not bytes transferred; the data comes from `/api/analytics/summary?hours=24`. Blocked and other connections are shown separately, and the denominator is not replaced by the sum direct + vpn.
- State, the applied profile, LAN and the active egress come from `/api/status`. An active FPTN takes precedence over the AdGuard setting when the egress is shown.
- WAN comes from `wan.ip` in the `/api/network/wan-status` response. The API does not return the subnet prefix, so the interface does not add `/19`.
- Geo databases show the file size and date from `/api/geo-info`. The numbers of domains and addresses are not filled in from the static brief.
- Discovery counters show all records and those sent to the tunnel. A missing route is not announced as waiting for a second confirmation.
- Uptime is not shown: the API in use does not have it. The side panel shows the gateway address.
- The overview refreshes every 30 seconds, and only while the overview is open in a visible tab. On logout, timers and streams stop; pending reconnects are cancelled too.

## Checks

```sh
python3 -m pytest tests/ -q
node --test tests/ui-model.test.cjs
python3 tests/ui_fixture.py --port 8766
```

Node is needed only to run the five model tests; the interface runs without it. The local fixture uses only the Python standard library, listens only on `127.0.0.1` and labels the page "TEST DATA". It does not run gateway code and does not change network settings. Its simplified responses are for checking the UI, not for imitating every service.

Checked on 14 September 2026:

- 478 Python tests and 5 JS tests pass. The four existing FastAPI warnings about `on_event` remain.
- The syntax of every inline script and of the new JS files was checked with Node.
- Every runtime resource loaded is local and present; the UI adapter loads before the authorization check.
- 22 detail pages were opened in a browser through the old hash links, and the overview separately; no JavaScript errors were recorded.
- DOM compared with the old page: every control ID is kept except three removed navigation elements (`nav-showall`, `nav-showall-label`, `nav-terminal`). There are no duplicate IDs.
- Checked visually: the overview in the light and dark themes at 1440×900 and 390×844, routing on desktop, rules and the menu on a phone. Russian and English were both checked; new labels were added to the existing dictionary.
- A test rule was added and saved through the browser; the save was confirmed by reading the fixture API's state. A draft surviving a trip to the overview and back was checked.
- Checked: choosing a profile, the choice surviving a background status refresh, and applying it through the existing POST.
- Checked: the profile dialog, the route test, Back/Forward, logout, API requests stopping after logout, and logging in again.
- Checked: HTTP 503 for status and unavailable statistics: a warning, no green status, dashes instead of counters.

## Limits of the check

The interface ships in the Shunt 2.20.0 package. It was not installed on the home gateway as part of this release. A real change of tunnel, DNS or network rules, service updates and the terminal WebSocket session need checking on the gateway itself. Their existing handlers are kept; the local fixture working does not prove how the network services behave.

## Package check

After the tests, the package was built with `packaging/build.sh` and checked:

```sh
python3 tests/verify_package.py dist/shunt_2.20.0_all.deb
```

It checks the version, the `all` architecture, that the Python code and static files match the sources, every MD5 sum, that every file is covered by a sum or listed in conffiles, root ownership, executable permissions, the syntax of the install scripts and of the Python, and that no caches are included. SHA256SUMS and package-checks.json are written next to the package. The check does not install the package or start network services.

On macOS the packager needs Homebrew dpkg and GNU coreutils/findutils/grep/tar with their `gnubin` in PATH. On Debian the stock dpkg-dev is used. This packages ready-made static files; it is not a frontend build.
