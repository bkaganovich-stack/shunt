# Brief for a redesign of the Shunt web interface

> **Closed.** The decision was made and implemented in 2.20.0: a six-section
> shell over the existing pages, no build step — `src/web/static/ui.css`,
> `ui.js`, `ui-model.js`. The brief is kept as a record of the conditions under
> which the choice was made: its constraints and numbers still apply to any
> later change to the interface.

This file exists so that an alternative can be proposed without reading the
5200 lines of `src/web/static/index.html`. Everything that constrains the
solution, and everything already measured, is here.

## What Shunt is

A home gateway on a mini PC that splits traffic transparently. It sits between
the ISP and the home network, intercepts connections in netfilter (TPROXY),
and decides for each one from lists: let it out directly or send it into the
tunnel. Russian and unblocked destinations go direct; anything blocked, from
either side, goes through AdGuard VPN (fallback: FPTN). It is managed through a
web interface on port 80.

The key point for the design: **the gateway knows where every packet goes and
why.** No home router knows that. Right now the interface draws it nowhere.

## Hard constraints

1. **No build step.** The interface is static files that `dpkg` puts in place.
   No npm, no bundler, no build step. It can be split into several files, Web
   Components are fine; a framework that needs a build is not.
2. **Two themes.** Dark (the main one) and light; both are already in the
   tokens.
3. **Localisation is keyed by the Russian source.** `static/locales/en.json`,
   767 lines of the form `"Russian text": "English text"`. Changing the Russian
   changes the key.
4. **Target hardware: Intel Celeron N3350, 4 GB.** The interface is opened from
   a phone and from a laptop.
5. **The 65 API endpoints already exist** and do not need rewriting.

## Tokens (from `index.html`; do not invent new ones)

```
dark:    bg #0f1117  bg2 #1a1d27  bg3 #232637  border #2d3148
         text #e2e8f0  muted #64748b  accent #6c8ef5  accent2 #4f6de0
         green #34d399  red #f87171  yellow #fbbf24  orange #fb923c
light:   bg #f4f2ee  bg2 #fbfaf9  bg3 #eceae5  border #d7d3cc
         text #1c1e21  muted #6a7078  accent #1a8a50  accent2 #2fc476
radius 10px · font -apple-system/Segoe UI · base size 14px
card: bg2, border colour border, radius 10, padding 20, bottom margin 16
```

## What exists now, in numbers

| | |
|---|---|
| `index.html` | 5239 lines, 246 KB, one file |
| of which | 492 lines of CSS, 1369 of markup, 3378 of JS (211 functions) |
| pages (tabs) | 21 |
| cards | 61 |
| API calls | 65 |
| external dependencies | 2 (in `static/vendor/`) |

What needs redoing is **the CSS and markup (~1860 lines)**. The data layer
survives the redesign whole.

## What is wrong

1. **There is one layout, and it just shrinks.** All four media queries are
   `max-width`. There is no wide-screen layout at all: 61 cards run in a single
   column on a phone and on a laptop alike.
2. **21 tabs** are not a wealth of features but the absence of a decision
   about what belongs next to what.
3. **Not a single picture.** Everything is labels and numbers. What the gateway
   knows better than anyone (where traffic goes and why) is drawn nowhere.

## Reference and anti-reference

The reference is the ASUS RT-AX88U web interface: **the graphics are archaic,
but the logic is right.** What works there: the network map answers "what is
connected to what" with one picture carrying live values on its nodes; the QoS
monitor shows the same data at two levels (two arrows for the shape, a table
under them for the details); AiProtection is a checklist with a verdict on each
row. What they share: first a picture of the state, then the numbers, and
editing happens where the thing is shown.

The task is to do better than that, not to look like it.

## Real data (use it, do not invent)

```
profile: blocked sites only · egress: AdGuard, United States · FPTN as fallback
connections per day: 178 057 — direct 124 945 (70%), tunnel 53 112 (30%)
manual rules: 24 direct + 1 to the tunnel (domain:anthropic.com)
found by probing: 53 entries, 0 in the tunnel (awaiting a second confirmation)
lists: ru-blocked 74 739 domains, 88 591 addresses; ru-available-only-inside 167
WAN 100.113.192.178/19 (the ISP's CGNAT) · LAN 192.168.100.1/24
uptime: 3 days 22 hours
```

## What to propose

Three screens, so that proposals can be compared with each other:

1. **Overview**, desktop (1440×900).
2. **The same overview** on a phone (390×844) — its own layout, not a shrunken
   desktop.
3. **Routing**, desktop: profile, lists, manual rules, what probing found.

Plus one proposal for grouping: how to bring 21 tabs down to 5–7 sections.

## Where to look

```
src/web/static/index.html          the whole interface
src/web/static/locales/en.json     translation, keyed by the Russian text
src/web/main.py                    API: search for @app.get/@app.post
src/web/static/ui.css              shell, layouts, breakpoints
src/web/static/ui.js               navigation and drawing the overview
src/web/static/ui-model.js         six sections over the old pages
docs/BACKLOG.md                    what is still to do
```

The repository is public: https://github.com/bkaganovich-stack/shunt
