# Component updates from the interface: stages 1–2

Status: stage 1 built in 2.34.0~beta11 (2026-12-08); stage 2 not yet.

Goal: the third-party parts of a gateway — xray, sing-box, the TrustTunnel
client, amneziawg-go, AdGuard VPN CLI, FPTN — can be checked for new versions
and updated from the interface, safely enough that the household does not
notice. Stage 1 is checking, stage 2 is a manual update with automatic
rollback. Batch and automatic updates (stages 3–4) are sketched at the end and
are out of scope here.

## Why

On 2026-12-07 updating three of these took an afternoon of hand work over ssh,
and each one needed something different:

| Component | How it was verified | How it was installed |
|---|---|---|
| sing-box 1.14.4 → 1.14.8 | GitHub artifact attestation (`gh attestation verify`) | binary copied over `/usr/bin/sing-box`, config checked with `sing-box check` first |
| TrustTunnel client 1.1.11 → 1.1.12 | GPG, AdGuard key `28645AC9…` | repackaged into `shunt-egress-bin`, installed with dpkg |
| amneziawg-go → v3.1.20261116 | none upstream: built from the tag with Go on a Mac | same package |

Two of the traps that came up are exactly what an unattended updater would walk
into: TrustTunnel 1.3.0 merges `setup_wizard` into the main binary, which
`build-egress.sh` cannot package, and sing-box 1.16 will refuse a config that
still has `independent_cache`.

## What exists today

There is already an update centre (`main.py`, "Update Center endpoints";
`features.py`). It does two things.

- **The Shunt package itself** (`self-update.sh`, `shunt-selfupdate.timer`).
  This part is sound, and stage 2 copies its pattern:
  - it runs outside the web process through `systemd-run`;
  - it writes its progress to a status file;
  - it refuses versions that are not newer;
  - it keeps the previous package and rolls back if the interface or routing
    does not come back.

  Its one weakness: it only checks `SHA256SUMS` from the same release, so a
  compromised release passes.
- **xray** (`/api/updates/xray-core`, `download_and_install_xray`). This part
  should not stay as it is:
  - **No checks on what it installs.** No signature or hash is checked; the only
    test is that the new binary answers `xray version`.
  - **It can downgrade.** It treats `latest != current` as "update available",
    so it would install an older release.
  - **It runs inside the root web request.**
  - **It overwrites a file dpkg owns.** `/opt/shunt/bin/xray` belongs to
    `shunt-xray`, so the next package upgrade silently reverts it, and
    `dpkg --verify` reports it.
  - **It never checks the result.** Nothing confirms traffic flows afterwards;
    the only rollback is a `.prev` copy that nothing ever restores.

  Stage 1 hides this button; stage 2 replaces it.

The gateway's own outbound traffic, root included, is TPROXYed into xray, so
downloads from the gateway already leave through the tunnel. GitHub is in
`CRITICAL_DOMAINS` and never ad-blocked. An unauthenticated API check of
about eight repositories a day is far below the limit of 60 requests an hour.

## Decisions

1. **One root of trust: a signed component manifest.** Gateways never trust
   "whatever is latest upstream" enough to install it. The maintainer vets each
   version once — the upstream signature or attestation, a release-notes
   review, a test against the cascade servers — and records it in
   `components/manifest.json`:

   ```json
   {"serial": 12, "issued": "2026-12-07T18:00:00Z",
    "components": {
      "sing-box": {"version": "1.14.8", "branch": "1.14",
                   "amd64": {"url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-linux-amd64.tar.gz",
                             "sha256": "…", "member": "sing-box-1.14.8-linux-amd64/sing-box"}}}}
   ```

   The manifest is signed with an ssh key: `ssh-keygen -Y sign`, checked with
   `ssh-keygen -Y verify` against `allowed_signers` shipped in the package.
   `openssh-client` is already a dependency since 2.33.0, so this adds nothing.
   - **Where it is published.** In the repository, fetched from
     `raw.githubusercontent.com`.
   - **What the gateway checks.** It refuses a manifest whose serial is lower
     than the last one it accepted, so nobody can replay an old one.
   - **Where the binaries come from.** Upstream URLs where upstream ships
     binaries. amneziawg-go has none, so our build is attached to a
     `components-<serial>` release on this repository.
   - **The price.** An update reaches gateways only after the maintainer vets
     it. Stage 1 still shows "newer upstream, not vetted yet", so nobody is in
     the dark.
2. **Components live in a store, not under dpkg.**
   `/opt/shunt/components/<name>/<version>/` holds each version, and
   `/opt/shunt/components/<name>/current` points at the one in use.
   - **The paths the system already uses stay valid.** `/opt/shunt/bin/xray`,
     `/opt/shunt/egress/bin/*` and `/usr/bin/sing-box` become symlinks into
     `current`, so no unit or script changes its path.
   - **dpkg is moved aside, not fought.** The package-owned files are diverted
     once with `dpkg-divert --rename`, so `shunt-xray` and `shunt-egress-bin`
     upgrades land beside the store instead of over it. Those packages remain
     what a fresh install starts from.
   - **Two versions are kept.** The one in use and the previous one, so
     rollback needs no network.
3. **One updater process.** A new script, `component-update.sh`, runs in the
   style of `self-update.sh`:
   - started by `systemd-run --unit=shunt-component-update`;
   - progress in `logs/component-update.json`;
   - each run recorded in `update_history`.

   It and `self-update.sh` take the same `flock` (`/run/shunt/update.lock`), so
   two updates never overlap. `self-update.sh` does not take a lock today, so it
   gains one.
4. **Maintenance flag.** While an update runs, `/run/shunt/maintenance`
   exists, holding an expiry time. It tells `health_monitor.py` and
   `egress_watchdog.py` to take no restart actions until the update is done.
   Otherwise the monitor, seeing an egress go quiet for a moment, would restart
   the very unit being swapped.
5. **Only patch releases are offered, within a vetted branch.** Each manifest
   entry names a branch (`1.14`, `1.1`). A new branch, such as sing-box 1.15
   or TrustTunnel 1.3, enters the manifest only after the maintainer has
   adapted the configs and packaging. Stage 1 shows it as "new major version —
   needs a Shunt update".
6. **AdGuard VPN CLI and FPTN are check-only in these stages.** Both have their
   own distribution channel and account state. Stage 1 reports new versions;
   updating them stays a manual step, documented in `docs/EGRESS.md`.

## Stage 1: checking

`check_components()` in a new `src/web/components.py`. It is called by the
existing `/api/updates/check` and by the daily timer, which already exists for
self-update and gets one more job.

**Installed version**, asked of each binary:

| Component | Command |
|---|---|
| xray | `xray version` |
| sing-box | `sing-box version` |
| TrustTunnel client | `trusttunnel_client --version` |
| amneziawg-go | `amneziawg-go --version` |
| awg | `awg --version` |
| AdGuard VPN CLI | `adguardvpn-cli --version` |
| FPTN | version of its package |

A component that is not installed is shown as absent, not as an error.

**Vetted version** comes from the signed manifest; the signature is verified
even here, because the number is shown as safe to install.

**Upstream version** comes from GitHub: the latest non-prerelease release, or
the latest tag for amneziawg-go, which publishes no releases.

**How versions are compared.** As parsed versions, never as strings. The state
of a component is one of:

- current;
- update available, vetted;
- newer upstream, not vetted;
- new branch, needs Shunt;
- unknown.

Errors are per component: one unreachable repository does not blank the table.

**UI.** The existing update card gains a table: component, installed, vetted,
upstream, a link to the release notes, and the state. The xray "Обновить"
button is removed in this stage. Its replacement comes in stage 2, so for one
release xray is updated the way the rest are today.

**Tests.**
- Version parsing, including `v` prefixes, TrustTunnel's `trusttunnel_client
  1.1.12` and the dated awg tags.
- Comparison that never downgrades.
- Rejection of a manifest with a bad signature or a stale serial.
- Per-component errors.

## Corrections from stage 1

- **Where it lives.** `src/web/components.py`. The manifest is the one from
  step 7a of the egress-drivers plan (`driver_store.fetch`, else the accepted
  copy), so the vetted column only ever comes from a verified signature. A
  failed fetch is shown above the table and the accepted copy is used.
- **Components.** xray, sing-box, TrustTunnel client, amneziawg-go, awg,
  AdGuard VPN CLI and FPTN (`fptn-client-cli`, upstream
  `fptn-project/fptn`). The last two are check-only. TrustTunnel's upstream is
  `TrustTunnel/TrustTunnelClient`.
- **amneziawg-go cannot say its version.** Its `--version` prints a constant
  that upstream never changes (`0.0.20250522` on every tag). A manifest entry
  may carry `known: {<sha256 of the binary>: <version>}`; an unknown build is
  shown as unknown, never as current.
- **Manifest entry.** `{"version", "branch", "known"?, "amd64"?}`; `amd64`
  (url, sha256, member) is optional until stage 2 uses it.
  `tools/manifest.py set-component` writes one.
- **States.** current, update (vetted), unvetted, new-branch, unknown,
  absent. "current" needs something to compare with; "update" only towards a
  newer vetted version; a pre-release tag is not a version.
- **No daily job yet.** The self-update timer runs only when automatic
  updates are on, so it is not the place. The check runs with "Проверить
  обновления" and its result is cached with the rest of the update check.
- **The xray button** is gone, and so are its endpoint's body and
  `download_and_install_xray`; `POST /api/updates/xray-core` answers 410.

## Stage 2: manual update with rollback

`POST /api/components/<name>/update` starts `component-update.sh apply <name>`.
`GET /api/components/status` reads the status file. The UI shows each stage
and, at the end, the before/after probe results.

**The pipeline.** Every stage is written to the status file, and every failure
names its stage.

1. **Lock and set the maintenance flag.**
2. **Fetch and verify the manifest:** its signature and serial. The version to
   install must be the one the manifest names, and newer than `current`.
3. **Download** through the tunnel (the same `curl` limits as
   `self-update.sh`), check the sha256 against the manifest, and unpack into
   `/opt/shunt/components/<name>/<version>.partial/`. Rename to the final name
   only when everything is in place.
4. **Preflight with the new binary, before anything is switched:**
   - xray: `xray run -test` on `xray.json` and on each bridge config in
     `/run/shunt-egress/*/bridge.json`;
   - sing-box: `sing-box check -D /var/lib/sing-box -C /etc/sing-box`;
   - the egress clients: `--version`.

   A failure here changes nothing on the gateway.
5. **Probe before:** record what works now (below).
6. **Switch:** repoint `current` (`ln -sfn` to a temporary name, then
   `mv -T`, so the switch is atomic) and restart the units that use the
   component:

   | Component | Units restarted |
   |---|---|
   | xray | `shunt.service`; the egress bridges, which run the same binary |
   | sing-box | `sing-box.service` |
   | TrustTunnel client | `shunt-egress@trusttunnel` |
   | amneziawg-go, awg | `shunt-egress@amnezia` |

7. **Probe after**, retrying for up to 60 s.
8. **Judge.** Anything that worked before and does not now means rolling back:
   repoint `current` to the previous version, restart, probe again, and record
   both results. Like `self-update.sh`, the update is judged on what it broke,
   not on what was already down.
9. **Clean up.** Keep the version in use and the previous one, delete the rest,
   clear the maintenance flag, release the lock.

**Probes**, each with a 10 s limit:
- the house path: `generate_204` through xray;
- the direct path: a `.ru` site;
- DNS: a lookup through `127.0.0.1:5335`;
- each running egress: `generate_204` through its SOCKS port (1081, 1083, 1084,
  and FPTN's);
- AmneziaWG: the latest handshake is less than 180 s old;
- sing-box: `sing-box.service` is active and its policy rules (table 2022)
  are in place, and, while the Proxy page's SOCKS inbound (tag `socks-tg`,
  port 1080 by default, read from the sing-box config the same way
  `socks_proxy_status()` does) is enabled, `generate_204` through it. The
  house's transparent traffic does not pass through sing-box, so without this
  probe a sing-box that fails to start would pass every other one.

**Manual rollback.** "Вернуть предыдущую версию" in the UI runs step 1 (the
shared lock and the maintenance flag, so it can never run alongside an update
or a self-update, nor have its restarts fought by the monitors), skips steps
2-4 (nothing is downloaded, and the target is older by design), then runs
steps 5-9 with the previous version as the target. Its own judge step rolls
forward again if the older version breaks what works now.

**First run on an existing gateway (migration).**
1. Copy each binary in place now into the store, under its own version.
2. Divert the dpkg-owned paths.
3. Create the symlinks.

No restart is needed, because the binaries are the same files. The
`postinst` of the first release that carries the updater does this, and so
does a fresh install.

**Maintainer side** (`packaging/vet-component.sh`). This does on the Mac what
was done by hand on 2026-12-07:
1. Download the release.
2. Verify it by the component's own method: GPG for TrustTunnel, the
   attestation for sing-box, the tag commit for amneziawg-go (built with
   `-trimpath`), and the release digest for xray.
3. Print the sha256.
4. Update `manifest.json` and bump the serial.
5. Sign the manifest with the maintainer's key, which never goes on a gateway.

**Tests.**
- The pipeline against a fake store and a fake `systemctl`:
  - a failed preflight changes nothing;
  - a failed probe rolls back;
  - a probe that was already failing before does not trigger a rollback;
  - the lock blocks a second run;
  - the maintenance flag silences the health monitor's auto-fixes.
- The migration is idempotent and leaves `dpkg --verify` clean.
- A live run on the gateway, one component at a time, starting with sing-box,
  which affects the least traffic.

## Stages 3 and 4, for later

- **Batch.** Stage 2 run for each component in turn, from least to most risky
  (sing-box, TrustTunnel, AmneziaWG, xray), stopping at the first failure.
- **Automatic.** Batch, run by the timer in a night window. It applies only
  manifest entries within the vetted branch, is off by default, and records the
  result in `update_history` and in the notification webhook.

## Risks that remain

- **A bad version can still be vetted and pass the probes.** It might, for
  example, break only one site. The previous version stays one click away.
- **The probes cannot see the cascade servers' side.** Client/server
  compatibility is checked when a version is vetted, not on the gateway.
- **If GitHub is unreachable, stage 1 degrades to "unknown"** and stage 2
  refuses to run. Nothing breaks, nothing updates.

## Open questions

- Where AdGuard VPN CLI publishes its versions and whether its own update
  command is safe to call. To check before stage 1.
- How FPTN reports its version.
- Whether amneziawg-go has a version flag.
- Whether to keep the manifest in this repository or in a separate one, so
  that vetting a component does not need a Shunt commit.

## Effort

| Part | Estimate |
|---|---|
| Stage 1, including the manifest format and signature check | 2–3 days |
| Stage 2: store, migration, updater, probes, UI, maintainer script | about a week |
