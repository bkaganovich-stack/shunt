# Routing profiles

A profile is one model for the whole network, for devices and for groups. The
Xray configuration and the preview use the same ordered set of rules. The
interface stays static HTML/CSS/JavaScript: no build step and no extra
dependencies.

## Priorities

Local and service destinations and the VPN server's address are protected
first. Then come the global manual rules (direct before tunnel), the device's
policy, its group's policy, subscriptions and the network profile. An explicit
device policy overrides the network profile. The emergency profile "All direct"
turns tunnelling off for the whole network, devices with their own policies
included.

In "Blocked sites only" the order is:

1. `geosite:ru-available-only-inside` → direct.
2. The profile's custom rules, then Apple CDN (if on), the profile's exact
   exceptions, the enabled service sets, domains found by probing,
   `geosite:ru-blocked` → tunnel.
3. Video calls (if on) → direct.
4. Addresses found by probing → tunnel.
5. `geosite:category-ru` and `geoip:ru` → direct.
6. Protection of shared Google frontends from overly broad IP entries.
7. The chosen `geoip:ru-blocked`, `geoip:ru-blocked-community` → tunnel.
8. The existing TCP/5228 exception → direct; then the default route.

`ru-blocked` already includes antifilter-download-community, so by default
there is no separate duplicate list. On the "Lists and services" tab a
drop-down offers every geosite.dat and geoip.dat category actually installed
that is not yet in the profile. Choose a category and press "Add list". A large
list can raise memory use; adding it does not guarantee that every resource of
a page is reachable. Any list in the profile can be switched off for a while
with its checkbox or removed from the profile; a removed list is offered in the
drop-down again, and "Restore profile defaults" brings back the factory set.
Changes apply after "Save". A new list that is missing is rejected before
saving, inactive profiles included. Subscription URLs, external .dat files and
@attribute filters are not supported here.

The "Custom rules" tab takes up to 100 rules: an exact domain, a domain with all
its subdomains, an IPv4/IPv6 address or a CIDR subnet; the route is direct or
through the tunnel. Values and routes can be edited in the row, the arrows
change priority, the cross deletes a rule. The first match decides the route.
Custom rules apply before Apple CDN, diagnostic exceptions, services and lists,
but after private networks, the global manual rules and the protected
ru-available-only-inside. They belong only to the selected profile and count
when that profile is assigned to a device or group. The emergency "All direct"
still allows no tunnelling. The old exact exceptions and diagnostic results
stay as a separate block on the same tab. Reset and undo keep profiles isolated
as before.

The OpenAI, Anthropic, YouTube and Telegram sets hold domain rules and source
links that are visible in the interface. They are on by default for "Blocked
sites only". They are the main destinations, checked against their sources,
not a guarantee of covering every client or future dependency. Shared CDNs and
third-party analytics are not redirected wholesale. Telegram clients that
connect by IP also need IP lists. The sets are updated with Shunt; the geo
databases separately. Changing settings does not check every domain's
reachability automatically.

## Editing and history

- `profile_overrides` holds changes to the standard profiles.
- `custom_profiles` holds named copies with their original state and family.
- `profile_history` holds one previous state of each profile.
- **Restore profile defaults** brings back the factory settings of this
  profile. For a copy, the reset brings back its state at the time it was
  created.
- **Undo last change** brings back the last saved state of this profile; a
  reset can be undone too. Undo is one step and uses up the history entry; it
  is not a switch between two versions.
- The global manual rules, DNS, VPN servers, network settings and other
  profiles are kept through these actions. The old global Apple and video-call
  switches are read as old preferences until a profile is explicitly changed.
- "Modified" means different from the factory state (for a copy, from its
  original).
- Saving the profile in use applies the configuration; saving one not in use
  only saves the settings. Creating a copy does not switch the active profile.
- A form revision stops a stale tab from overwriting the settings.

Every change is validated before it is written. A failed apply does not save
the new profile settings. Xray is still restarted on apply, which can break
current connections. Hot-swapping rules is not part of this version.

## Checking and diagnostics

**Preview** takes a domain or HTTPS address, a draft profile and an optional
device IP. It explains what the configuration does; it is not a trace of a
packet that actually went through. Without a device IP it shows the network
profile. Preview does not account for the specific TCP/5228 port rule. Unknown
DNS or IPs and differences between CDN addresses limit how accurate the
prediction is.

**Diagnostics** makes two limited HTTPS requests for `/` to one public IP: from
the WAN interface and through the active egress's SOCKS. The domain is kept for
SNI and for checking the TLS certificate. The address is pinned after the DNS
check; local, service and mixed answers are rejected. DNS gets at most 5
seconds, the requests 12 seconds each, in parallel; a response is capped at
1 MiB. Redirects are not followed. Passwords, cookies, the URL path and the
query of a pasted link are not sent.

The report shows the DNS addresses, the IP checked, HTTP codes, transport
errors and timings. A refusal or transport error direct, with HTTP 2xx through
the tunnel, leads to a proposed exact domain exception. 3xx, 429, 5xx and
unfinished responses do not confirm that the bypass works. Both paths failing
does not prove that the site is down. Authorization, JavaScript, page resources
and a real browser are not checked; the cause of a restriction is not
attributed to Roskomnadzor or to the site's owner without evidence. Checking one
IP does not rule out problems with IPv6 or with another CDN node.

Applying a report is a separate action: it adds `full:hostname` to the selected
profile only, without changing the global manual rules. The entry is visible in
the settings; it can be deleted, or the last change undone. It is a permanent,
explicit exception with no automatic TTL. If a higher-priority rule overrides
the exception, or the tunnel is not set up, applying is refused. A report is
valid for 15 minutes; a change of the settings profile, egress or DNS requires
running the diagnostics again. Reports live only in the process's memory and
are lost when the web service restarts. Direct key-based Xray egresses without
SOCKS do not support the comparison probe yet: the report shows the path as
unavailable and offers no automatic fix.

## Database updates

The stock systemd timer checks upstream daily. The download is protected from
parallel runs. Before replacing anything, it checks that the needed categories
are present and, if Xray is installed, its configuration with the new
databases. Whole files are replaced with rename; the version and date are
written to `geo-version.json`. Unchanged files do not cause a restart. Updates
with changed data still require a restart. User scheduler jobs keep the
interval set earlier.

## Checks before installing

The automated tests cover the model, priorities, devices and groups,
reset/undo isolation, apply errors, stale forms, DNS/SSRF, request limits,
tying a recommendation to an egress, and geo database updates. The local
`tests/ui_fixture.py` is a demo server with clearly marked test data; it does
not contact the gateway. Confirming that particular sites are reachable needs a
check on the home gateway's real WAN and VPN after installing. The local tests
do not prove that.
