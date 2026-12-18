# Pocket DNS — design sketch

Written 2026-12-18. Status: experimental app + UDP/TCP tunnel implemented;
not a verified or production-ready VPN. See BUILDING.md and Reports/2026-12-18.md.
Pocket DNS is an independent app using the Unbound resolver by NLnet Labs.
Public name and trademark clearance has not been confirmed.

Version 0.3 adds network-aware recursive egress with IPv6 health gating and
experimental OS-discovered NAT64 egress; see Reports/IPv6-0.3.md.
Version 0.2 added lwIP-backed TCP DNS; see Reports/TCP-0.2.md.
The user reports 415 successful queries plus browsing and Wi-Fi/cellular switching
on 0.1. This is valuable smoke-test evidence, not full reliability validation.

## Goal
On-device recursive, caching, DNSSEC-validating Unbound for the iPhone's
system DNS, with optional public blocklists and personal allow/block rules.
No home server, paid DNS service, account, or analytics required.
Not a traffic-encryption VPN: recursive queries ordinarily leave the phone
as plain DNS to root/TLD/authoritative servers. DNSSEC validates authenticity,
not confidentiality. Apps with independent encrypted DNS can bypass this.

## Existing-components preflight
- Embed NLnet Labs Unbound, rather than implement a recursive resolver.
  libunbound is the first integration candidate; BSD-3-Clause.
- AdGuard for iOS is an existing open-source reference for DNS filtering UX
  and extension plumbing, not a verified turnkey on-device Unbound solution.
  Its repository is GPL-3.0: do not copy implementation without licence review.
- Use Apple's SwiftUI, NetworkExtension, URLSession and App Groups.
- Reuse an audited packet/TCP stack if necessary after dependency/licence
  review. Do not casually build a production TCP implementation from scratch.

## Proposed architecture

    SwiftUI application (control plane)
      Home | Lists | Rules | Activity | Settings
        | VPN configuration / provider messages
        | App Group: versioned config and compiled rule snapshots
        v
    Packet Tunnel extension (data plane, works without app open)
      Virtual DNS address and narrow routes, not a default traffic route
        -> IPv4/IPv6 packet validation and DNS transport adapter
        -> policy matcher: allow / block / resolve
        -> embedded Unbound via small C bridge
        -> direct recursive queries on physical network
        <- response, validate/rebuild DNS and transport metadata
      Bounded counters/event buffer; no network telemetry

The tunnel and routing proposal is experimental, not Apple-endorsed DNS
proxy architecture. Apple's TN3120 advises against using packet tunnels
solely to intercept DNS; distribution and OS behaviour remain gates.

### DNS routing clarification
We do not edit saved Wi-Fi/cellular DNS settings or install a standalone DNS
profile. While active, the VPN supplies tunnel-scoped DNS settings pointing to
a synthetic resolver address routed into the extension. The extension passes
those queries to embedded Unbound. This temporarily changes effective DNS
selection via the VPN; merely enabling a tunnel does not capture DNS by itself.
Ordinary web/app traffic stays outside the tunnel.

### Resolver bridge
- Cross-compile pinned Unbound and required dependencies for iOS arm64;
  simulator slices separately, then package as an XCFramework.
- Start with libunbound asynchronous resolution in thread mode; never fork
  a process or attempt to run a command-line daemon on iOS.
- libunbound returns wire-format answers, but is NOT a transparent raw-query
  forwarding API. Verify EDNS, flags, DNSSEC bits, IDs, unusual record types
  and malformed inputs. Decide whether its API is sufficient before committing
  to it; a deeper in-process Unbound server integration may be necessary.
- Keep one long-lived bounded resolver/cache; no new context per request.
- No forwarding configuration by default. Never load system resolver settings
  accidentally: that could loop or replace recursion with upstream forwarding.
- Bundle root trust-anchor bootstrap material; plan safe RFC5011 persistence
  in extension-writable storage. Verify sandbox compatibility experimentally.
- DNSSEC bogus => SERVFAIL, never quietly retry without validation.
- Enforce deadlines, query concurrency and memory ceilings; cancel on stop.

### Tunnel transport and lifecycle gates
- Route only synthetic resolver destination(s); don't swallow ordinary traffic.
- Validate outgoing Unbound sockets escape the tunnel; test both address families.
- UDP DNS first for the experiment, but TCP DNS support is a release gate,
  including truncated responses, retries, checksums and fragmentation handling.
- Reconcile network settings and resolver sockets across path changes; avoid
  restart loops and bound retries. Expose starting/active/degraded/stopped.
- VPN on-demand is a later opt-in, not a promise of unsupervised always-on VPN.
- While active, resolver failures produce explicit errors, not silent forwarding.
  If iOS terminates/disables the tunnel, system DNS may resume: no kill-switch claim.
- Networks blocking direct UDP/TCP 53 may make recursion unavailable. Offer a
  clear diagnostic and manual disconnect; any future upstream fallback must
  be explicitly enabled and visibly labelled as a different resolver mode.

## Screen sketch (illustrative labels; no fabricated live metrics)

    HOME
    Pocket Resolver                  [Settings]
    DNS: Off / Starting / Active / Degraded
    [ Enable on-device DNS                    ]
    Resolver: Unbound · Local recursion
    DNSSEC validation: enabled
    Filtering: off / enabled      [Pause 5 min]
    Queries today: —    Blocked: —    Cache: —
    Last problem / network health

    LISTS
    [Search catalogue]              [+ List URL]
    [toggle] List name       Category · Publisher
             Domains · Last successful update
             Source · Licence · Description
    [Update now]    Failed update? Last good version stays active

    RULES
    [+ Rule]  Domain | Allow/Block | Exact/With subdomains
    Search, edit, delete; explain precedence before saving

    ACTIVITY (off by default)
    Time · Domain · Type · Allowed/Blocked/Error
    Tap -> reason, matching list/rule, validation result if available
    [Allow domain] [Block domain] [Clear history]

    SETTINGS
    Enable optional local history and retention
    Cache limit, clear cache, export redacted diagnostics
    Update behaviour, pause duration, reconnect preference
    Explain local VPN, DNS privacy and compatibility limitations

No charts or large lists inside the extension's hot path. UI shows actual
provider state, not merely a saved enable toggle.

## Filtering contract
1. Explicit custom allow (exact or suffix) wins over block rules.
2. Explicit custom block.
3. Enabled subscription block entries.
4. Otherwise resolve through Unbound, normally using its cache.

Rules apply before resolver-cache lookup so newly blocked domains don't leak
from cached answers. Label deliberate blocked answers as policy results, not
DNSSEC-validated data. Default blocking response: NXDOMAIN with short TTL;
optional zero-address mode later. DNSSEC AD flag must not be set on synthetic
answers. Alias/CNAME target filtering is a separate feature and test gate;
initial query-name filtering must not claim to catch all alias chains.

Initial formats: domain-per-line and hosts files, accepting only blocking
hosts entries (0.0.0.0/::/127.0.0.1), not arbitrary IP remapping. Report
unsupported AdGuard/ABP syntax, never silently pretend full compatibility.
Normalize case, IDNA and trailing dots; match suffixes on label boundaries.
Reject URLs, paths, invalid names and accidentally overbroad rules.

## Catalogue and updates
- Ship small curated metadata catalogue, not other people's lists baked in.
- Review each list's maintenance, redistribution licence and format before inclusion.
- No lists silently enabled; explain overlap, false positives and count semantics.
- Custom HTTPS URLs; enforce download/time/redirect/domain-count limits.
- Stage download -> validate -> normalize/deduplicate -> compile -> atomic swap.
- Keep provenance per match and last-known-good snapshot; failed update never
  empties protection. Require extension acknowledgement of snapshot version.
- Compile away from the packet-handling path; measure peak memory during swaps.
- Download in app and optionally best-effort background tasks; iOS background
  scheduling is not an exact update timer. Display stale status and retry later.

## Intended source layout (core prototype created; filtering remains planned)
    App/                  SwiftUI screens and tunnel manager
    PacketTunnel/         provider, transports, lifecycle
    ResolverBridge/       C ABI and Swift wrapper for embedded Unbound
    Shared/               config models, policy matcher, snapshot format
    ListCompiler/         parsers, normalizer, compact suffix index
    Tests/                protocol fixtures, rule and update tests
    Vendor/               pinned dependency manifests and notices
    Scripts/              reproducible XCFramework build

## Delivery gates
A. Mac preflight: verify Xcode/SDK, developer signing and extension entitlements.
   Create app + packet-tunnel targets and App Group; physical iPhone required.
B. Resolver spike: real recursive lookup on iPhone, valid/bogus DNSSEC cases,
   no upstream forwarder, bounded resource use; app stays open for this test.
C. Tunnel spike: system DNS goes through local Unbound without ordinary traffic
   tunnelling, supports UDP/TCP and IPv4/IPv6; loop/bypass behaviour measured.
D. Reliability: close app, overnight lock, airplane mode, Wi-Fi/cellular swaps,
   captive portal, IPv6-only/NAT64, blocked port 53, OS termination and restart.
   Record memory, energy, latency and failures; do not call reliable beforehand.
E. Basic custom rules, then subscription compiler/catalogue and optional history.
F. Distribution review, dependency audit, privacy policy and broader device tests.

## Current Mac access
- Verified 2026-12-18: paired node the build Mac is connected; remote shell works.
- Xcode 27.2, build 27B52; developer path /Applications/Xcode.app/Contents/Developer.
- Signed app + packet-tunnel extension build succeeded with the existing Apple
  development identity; Xcode obtained explicit app/extension provisioning profiles.
- Physical iPhone installation succeeded. No VPN was enabled and no saved
  Wi-Fi/cellular DNS settings or firewall settings were changed.
- Version 0.3 selects recursive egress from network capabilities, probes IPv6
  before using dual-stack transport, and can use an OS-discovered NAT64 prefix.
  Native IPv6/NAT64 on a real iPhone remains unverified; no DNS64 client-answer
  synthesis is implemented. See BUILDING.md and Reports/IPv6-0.3.md.

## References
- https://github.com/NLnetLabs/unbound
- https://unbound.docs.nlnetlabs.nl/en/latest/manpages/libunbound.html
- https://github.com/AdguardTeam/AdguardForiOS
- https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers
