# AGENTS.md — Pocket DNS

Guide for any coding agent (Codex/ChatGPT, Claude, others). Model-neutral on
purpose: the owner switches between providers mid-project, so **this file,
`git log` and `Reports/` are the shared memory**. Chat history is not.

## Start of every session
1. Read this file, then `git log --oneline -15` and `git status --short .`.
2. Read **Current state** below; it is the hand-off from the previous agent.
3. Check facts that can change (installed build, phone reachability, upstream
   versions) before relying on them.

## End of every session (or before context compaction)
Update **Current state**: installed build, HEAD, what was verified and how,
what is unverified, open items. Keep it short; replace stale lines instead of
appending history. History belongs in commit messages.

## What this is
iOS app + Packet Tunnel extension running NLnet Labs Unbound (libunbound) on
the iPhone as a recursive, caching, DNSSEC-validating resolver, with optional
AdGuard/Pi-hole style blocklists. Only DNS is routed into the tunnel
(198.18.0.1 and fd71:706f:636b::1); ordinary traffic is untouched.
Design: `README.md`. Build details: `BUILDING.md`. Investigations: `Reports/`.

## Layout
- `App/` SwiftUI app: `PocketDNSApp.swift` (home, Debug, network tools),
  `Filters.swift`, `Settings.swift` (Settings, home stats card, `HomeLink`),
  `Verification.swift`.
- `PacketTunnel/PacketTunnelProvider.swift` packet loop, UDP/TCP DNS, filter
  decisions, recent queries (memory only), hourly stats, app messages.
- `Shared/` code in both targets. `DNSMessage.swift` parsing and reply
  formatting; `Resolver.swift` libunbound wrapper (event-driven, queue past the
  in-flight cap); `FilterEngine.swift`; `FilterStore.swift` (App Group paths,
  message names, stability log, stats store); `QueryStats.swift`.
- `ResolverBridge/` C bridge to libunbound + NAT64. `TCPBridge/` lwIP TCP DNS.
- `Vendor/` built Unbound/OpenSSL per platform, lwIP source, root trust
  anchors, licence notices. Produced by `Scripts/build-deps.sh` (pinned
  upstream tarballs with SHA-256; no patches).
- `Tests/ProtocolCoreTests` portable XCTest; `Tests/*.c|.swift|.py` Mac-only
  resolver/TCP tests driven by `Scripts/test-network.sh`.

## Machines and workflow
- **Source of truth:** this repository, branch `main`, at
  `<repo>` on the Linux host. No remote yet.
  It became its own repository on 2026-12-20 (full history kept); the
  workspace repository ignores it.
- **Mac (the build Mac):** `<mac-copy>`, *not* a git checkout.
  Reach it through the agent node (`exec` with node the build Mac); plain SSH times
  out. Copy files over: tar the changed paths, serve briefly over the tailnet
  (`python3 -m http.server --bind <tailnet-ip>`), `curl` on the Mac, compare
  SHA-256 against `git show HEAD:./<path>`, then stop the server.
- **Never copy `PocketDNS.xcodeproj/project.pbxproj` to the Mac.** The Mac
  copy holds the signing team; the repo deliberately does not. When files are
  added or removed: sync `Scripts/generate-project.py`, then on the Mac run
  `DEVELOPMENT_TEAM=<team> python3 Scripts/generate-project.py`, reading
  `<team>` from the Mac's existing project (`grep DEVELOPMENT_TEAM`) first.
  In the repo, regenerate without the variable, and `git checkout` the two
  `Info.plist` files if only key order changed.
- **Device:** iPhone "the test iPhone" (`xcrun devicectl list devices`).

## Commands
- Linux, portable tests: `swift test` (must pass before committing).
- Mac, resolver/TCP/live DNSSEC tests: `Scripts/test-network.sh`.
- Mac, signed device build (bump N; see Current state):
  ```sh
  xcodebuild -project PocketDNS.xcodeproj -scheme PocketDNS -sdk iphoneos \
    -configuration Release -derivedDataPath ~/Library/Developer/Xcode/DerivedData/PocketDNS-device14 \
    -destination 'generic/platform=iOS' -allowProvisioningUpdates CURRENT_PROJECT_VERSION=N build
  A=~/Library/Developer/Xcode/DerivedData/PocketDNS-device14/Build/Products/Release-iphoneos/PocketDNS.app
  xcrun devicectl device install app --device <UDID> "$A"
  xcrun devicectl device info apps --device <UDID> --bundle-id local.pocketdns.app   # verify build
  ```
- The Linux toolchain cannot build SwiftUI/NetworkExtension code. App,
  tunnel and `Resolver.swift` changes must compile in Xcode before they are
  committed (Xcode's Swift has rejected expressions Linux accepted).

## Adding a source file
Update all that apply: `Scripts/generate-project.py` (shared list or target
list), `Package.swift` (if portable and tested), `Scripts/test-network.sh`
(if `FilterStore.swift`/`Resolver.swift` now depend on it), then regenerate
the project as above.

## Invariants (do not break)
- Unbound always validates DNSSEC; a client's CD bit is echoed, never obeyed.
- Never drop a DNS query silently: answer, or return an explicit error reply.
- Rebuilt replies keep EDNS/DNSSEC records the client asked for and keep
  compressed names valid.
- No domain names on disk. Recent queries live in tunnel memory only; stats
  are hourly counts (48 h) in the App Group, excluded from backup.
- No idle wakeups in the tunnel: resolver wakes on the libunbound fd; lwIP
  ticks fast only while a TCP connection exists; stats flush is batched.
- Do not add Network Extension types beyond Packet Tunnel.

## Conventions
- Commits: **signed** with the owner's key (`commit.gpgsign` is on). Agent
  shells need `export GNUPGHOME=~/.config/gnupg`; signing works only while
  the owner has unlocked gpg-agent (no pinentry in agent shells). If it
  fails, commit with `-c commit.gpgsign=false` and tell the owner. Split by concern;
  fold build fixes into the commit they belong to (fixup + autosquash) only
  if nothing else sits on top and nothing was pushed.
- Do not commit debug-only switches or hard-coded personal hosts.
- User-facing text: plain, short, no trailing full stop on status subtitles.
- Report what was verified on the device separately from what was inferred.

## Current state (update me)
_Last updated 2026-12-20._
- Installed on the test iPhone: **0.4.3 (25)** (local); TestFlight has build 13. The
  project default build number is 25; use 26+ for the next build or upload.
- Recent work: EDNS/DNSSEC-preserving replies; answer instead of drop for
  unsupported queries; queue bursts past 128 in flight; event-driven resolver;
  hourly stats with home card (Queries, Blocked, Answered, Avg reply) and
  DNSSEC share in Debug; Settings screen (stats toggle, reset, About with
  linked Unbound version, Limitations); Enable without confirmation.
- Verified: `swift test` 42 pass/1 skipped (Linux); `test-network.sh` passes
  on the Mac; builds 23–25 installed and version-checked on the phone.
- Not yet verified in real use: Mail with the IPv6 tunnel DNS server restored
  (build 22+; it was removed while chasing a Mail delay, so check it first if
  Mail slows), battery use, stats card on the device.
- Upstream: Unbound 1.26.3 and OpenSSL 3.5.10 were the latest on
  2026-12-20. Root anchors include KSK-2017 and KSK-2024.
- All commits are signed (re-signed during the repository split).
- Open:  The Mac copy of `Tests/` and `Package.swift` lags the repo (Linux runs the
  full portable suite).
