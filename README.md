# Retichat Web

> **⚠️ Work in Progress** — This project is under active development. APIs, protocols, and UI may change.  
> **🤖 AI-Assisted Development** — A significant portion of this codebase was generated and refined with AI coding assistance (GitHub Copilot / Claude). All generated code has been reviewed and tested by a human developer.

Browser chat client for the [Reticulum Network Stack](https://reticulum.network/). Drop this folder onto any static web server — no npm, no build step, no Node.js required.

Connects to a [Reticulum-post](https://github.com/jrl290/Reticulum-post) HTTP exchange node to send and receive encrypted LXMF messages across the Reticulum mesh.

## Architecture

```
┌──────────────────────────────────────────────┐
│  Retichat Web (Browser)                      │
│  ┌──────────┐  ┌──────────┐  ┌────────────┐ │
│  │  UI (JS) │──│  RNS.js  │──│  HTTP Poll  │ │
│  │  Two-panel│  │  LXMF    │  │  Exchange   │ │
│  │  layout  │  │  Crypto  │  │  Client     │ │
│  └──────────┘  └──────────┘  └──────┬─────┘ │
└─────────────────────────────────────┼───────┘
                                      │ HTTP POST
                                      ▼
┌──────────────────────────────────────────────┐
│  Reticulum-post (PHP Router)                 │
│  ┌──────────────────┐  ┌──────────────────┐ │
│  │  HTTP Exchange   │  │  Python Bridge   │ │
│  │  API (index.php) │──│  (PostInterface) │ │
│  └──────────────────┘  └────────┬─────────┘ │
└─────────────────────────────────┼───────────┘
                                  │
                          ┌───────┴───────┐
                          │  Reticulum    │
                          │  Backbone     │
                          └───────────────┘
```

## Transport Mechanisms

### Pull-Poll (One-Way Initiation)

The primary transport mode. The browser client **pulls** by periodically HTTP POSTing queued outbound packets to the PHP router, and receiving any inbound packets queued for it in the response. This works through firewalls, shared hosting, and NAT — the client initiates every request, the server never pushes.

```
Client                              PHP Router
  │                                     │
  │── POST /exchange (outbound pkts) ──►│
  │◄─ JSON response (inbound pkts) ────│
  │                                     │
  │        ... wait (poll interval) ... │
  │                                     │
  │── POST /exchange (outbound pkts) ──►│
  │◄─ JSON response (inbound pkts) ────│
```

- No WebSocket, no raw sockets, no open inbound ports
- Works behind any static web host or CDN
- Poll interval is adaptive (speeds up when messages are flowing)

### Push-Push (Two-Way Initiation)

When two nodes both have registered interfaces and have exchanged announces, the transport can operate in **push-push** mode. Either side can initiate a transfer at any time — packets flow bidirectionally without polling. This requires both nodes to be reachable (e.g., via Direct Sockets or a mutually accessible exchange node).

```
Node A                               Node B
  │                                     │
  │──── announce (lxmf.delivery) ──────►│  path established
  │◄─── announce (lxmf.delivery) ──────│  bidirectional
  │                                     │
  │──── LXMF message ──────────────────►│  either side pushes
  │◄─── LXMF message ──────────────────│  independently
```

## Features

- **Zero tooling** — pure ES modules loaded directly by the browser via import maps
- **Two-panel responsive UI** — sidebar + chat on wide screens (≥800px), slide-in chat on phones, modeled after Retichat iOS
- **Dark theme by default** with light mode toggle (matches iOS design language)
- **HTTP exchange transport** — no WebSocket, no raw sockets, works behind any hosting
- **End-to-end encryption** — AES-256-CBC + X25519 key exchange matching Python RNS reference
- **Privacy filter** — only accept messages from contacts you've explicitly added (off unless you turn it on in Settings; the phone apps turn it on by default)
- **Contact management** — add by destination hash or lxmf:///lxma:// link, share your own identity
- **Glass-morphism UI** — translucent surfaces matching iOS GlassBackground design language

## Quick Start

1. Edit `config.json` — set `exchangeUrl` to your Reticulum-post node
2. Drop this folder on any static web server
3. Open in a browser

```json
{
    "exchangeUrl": "https://your-node.example.com/reticulum",
    "announceIntervalMs": 300000
}
```

`announceIntervalMs` is how often the page looks whether an announce of its
address is due, not how often it announces. An announce is due for a new
interface id, name or network stamp, or 65 minutes after the last one
(`LXMF_BEHAVIOUR.md` §4.1).

## Structure

```
├── index.html              Entry point (import map + mount)
├── app.js                  Main application (UI + the network client)
├── config.json             Node URL + preferences
├── style.css               Theme system + responsive layout
├── retichat-icon.png       App icon (favicon + PWA)
└── lib/
    ├── reticulum/          Reticulum for the browser: identities, links,
    │                       requests, Resources, msgpack (a copy of
    │                       Reticulum-post's js/reticulum; see SOURCE.txt)
    ├── post/               The PostInterface to a Reticulum-post PHP node
    │                       (a copy of Reticulum-post's js/post)
    ├── lxmf/               The web client's LXMF client
    └── *.js                The app's own modules (Groups, Distros, Channels,
                            display names, attachments, ...)
```

## Dependencies

One outside module, loaded from a CDN (esm.sh) through the import map in
`index.html`:
- `buffer` 6.0.3 (MIT), Node.js's Buffer for the browser, with its own
  dependencies `base64-js` (MIT) and `ieee754` (BSD-3-Clause).

One library served from this site, loaded only in a browser whose WebCrypto
lacks X25519 or Ed25519 (`LXMF_BEHAVIOUR.md` §11.2), in
`lib/reticulum/vendor/`:
- `@noble/curves` 1.9.7 (MIT, Copyright (c) 2022 Paul Miller), its X25519
  and Ed25519, with the parts of `@noble/hashes` 1.8.0 (MIT, Copyright (c)
  2022 Paul Miller) they use. Its licence text is beside it
  (`lib/reticulum/vendor/noble-curves/LICENSE`,
  `lib/reticulum/vendor/noble-hashes/LICENSE`), and every file is pinned in
  `lib/reticulum/vendor/noble.json`. Reticulum-post's
  `js/THIRD_PARTY_NOTICES.md` says how it was taken from the npm packages.

Otherwise the network code uses only the browser's own WebCrypto.
`package.json` exists only for the test suite (`npm test`); there is no build
step and no `node_modules` in what is served.

`lib/reticulum/` and `lib/post/` were written with AI assistance from a written
description of Reticulum's behaviour (Reticulum-post's
`js/RETICULUM_BEHAVIOUR.md`), and `lib/lxmf/` from one of LXMF's
(`LXMF_BEHAVIOUR.md`); `lxmf-tests/PROVENANCE.md` and Reticulum-post's
`js/PROVENANCE.md` record what was read. The tests drive stock RNS and LXMF
(Python) as black boxes; nothing of them is in the web client.

## Related Projects

- [Reticulum-post](https://github.com/jrl290/Reticulum-post) — PHP HTTP exchange router + Python bridge
- [Reticulum](https://github.com/markqvist/Reticulum) — Python reference implementation
- [Retichat Android](https://github.com/jrl290/Retichat-android) — Native Android client
- [Retichat iOS](https://github.com/jrl290/Retichat-ios) — Native iOS client

## License

MIT (`LICENSE`). `lib/reticulum/` and `lib/post/` are MIT under Reticulum-post's
notice (Copyright (c) 2026 James LaFarge), except `lib/reticulum/vendor/`,
which is `@noble/curves` and `@noble/hashes`, MIT under Paul Miller's notice
(see Dependencies).
