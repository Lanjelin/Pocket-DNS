# Build and test the prototype

## Scope
This is an experimental resolver/tunnel spike, not a shipping DNS app.
The app and extension both embed Unbound 1.26.3 + OpenSSL 3.5.10 as static
libraries. The library uses pthread async mode, never fork mode. There is no
upstream forwarder, resolv.conf import, telemetry or public blocklist download.

The tunnel routes only two synthetic DNS destinations. Ordinary IP traffic
is not forwarded. Its UDP adapter accepts IPv4 and IPv6 client packets. Version 0.3 uses
`NWPathMonitor` to select recursive transport:

- IPv4 path: IPv4 recursion.
- Dual stack: retain IPv4 while probing direct IPv6 root DNS (two numeric root
  endpoints, bounded to 1.5 seconds each). Enable IPv6 only on a valid reply;
  IPv4 stays preferred. A later dual-stack query timeout causes a deferred
  IPv4-only context rebuild and retry, retaining DNSSEC validation.
- IPv6 only: native IPv6, with optional NAT64 egress discovered through Darwin
  IPv4-literal synthesis. Verify both 192.0.0.170/.171 synthesized addresses and
  all six RFC6052 prefix lengths; never assume the well-known prefix. Missing
  discovery is visible in diagnostics; IPv4-only authoritative servers may fail.
- Offline: cancel pending work and fail explicitly; recover on the next path.

The adapter does **not** synthesize DNS64 AAAA answers for client apps. NAT64
**resolver egress** is not full IPv6-only iPhone compatibility. Native IPv6 and
NAT64 end-to-end remain unverified on the actual phone/lab network. Capability
flags and a successful probe are samples, not guarantees of every server's
reachability. No public forwarder is imported or silently substituted.

TCP client DNS is implemented in version 0.2 using lwIP 2.2.1's raw API,
serialized on the tunnel state queue. UDP answers still respect their advertised
size and set TC; TCP retries can retrieve up to 65535 bytes. The adapter caps
client queries at 4096 bytes, accepted connections at 16, and idle connections
at about 30 seconds. It supports split length prefixes, segmentation, ordered
pipelining, retransmission and half-close. Extreme pipelining exceeding the
bounded input buffer is rejected; it is not unlimited buffering.

IP fragments and IPv6 extension headers remain unsupported. EDNS options
(cookies, padding, client subnet) are accepted and ignored. Checking Disabled is
accepted and echoed, but answers are still validated, so bogus data stays
SERVFAIL. Queries the adapter cannot serve get an explicit reply rather than
silence: FORMERR for malformed queries, BADVERS for EDNS versions other than 0,
REFUSED for non-IN classes and NOTIMP for ANY, zone transfers and other opcodes. See the network policy above for egress.
These limitations can still cause failures; this is an opt-in extended-test
build, not production-ready DNS. Trust-anchor rotation, energy measurements,
real-device TCP and overnight testing remain open.

## Dependencies
On the Mac: Xcode command-line tools, Apple SDKs, shell, make, Perl, curl.
The source project generator is dependency-free Python 3 and can run on Linux.
No Homebrew packages or Ruby gems need to be installed.

```sh
python3 Scripts/generate-project.py
./Scripts/build-deps.sh iphoneos
swift test
xcodebuild -project PocketDNS.xcodeproj -scheme PocketDNS \
  -sdk iphoneos -configuration Debug -derivedDataPath DerivedData \
  CODE_SIGNING_ALLOWED=NO build
```

The script verifies pinned SHA-256 checksums before extracting vendor source.
It builds only inside `.build/` and `Vendor/<sdk>/`, and installs nothing globally.
Notices are copied to `Vendor/Notices/`. Review/hash/version updates deliberately;
do not substitute a moving `latest` archive.
Optional SDKs: `macosx` for the native resolver smoke test and
`iphonesimulator` for arm64 Simulator (not yet verified here). This is not
an XCFramework/universal distribution build.

## Signing and installation
Use your Apple development team with Network Extensions enabled. The prototype
uses packet-tunnel entitlements and a shared App Group for filters and diagnostics. Team selection is intentionally not hard-coded.

```sh
xcodebuild -project PocketDNS.xcodeproj -scheme PocketDNS \
  -sdk iphoneos -configuration Debug -derivedDataPath DerivedDataSigned \
  -destination 'generic/platform=iOS' DEVELOPMENT_TEAM="$TEAM_ID" \
  -allowProvisioningUpdates build
xcrun devicectl --timeout 45 device install app --device "$DEVICE_ID" \
  DerivedDataSigned/Build/Products/Debug-iphoneos/PocketDNS.app
```

On the build Mac, SSH signing failed with `errSecInternalComponent`; the same build
through the macOS agent node succeeded. Use the GUI/session toolchain or
Xcode, rather than changing keychain ACLs or exposing an unlock password.
Xcode provisioned explicit app/extension profiles during this work.

An unrelated device-support auto-installer repeatedly printed
`Authorisation is required to install the packages`. Despite that warning,
SSH devicectl subsequently installed the app successfully. Judge each operation
by its actual install/launch receipt, not the warning alone. Node-based
devicectl timed out; SSH worked. After a timeout query installed apps before
retrying. No system support packages were manually installed.

## Native resolver smoke test
```sh
./Scripts/build-deps.sh macosx
xcrun clang -IResolverBridge -IVendor/macosx/include \
  ResolverBridge/ResolverBridge.c Tests/resolver-smoke.c \
  -LVendor/macosx/lib -lunbound -lssl -lcrypto -lexpat \
  -o .build/resolver-smoke
.build/resolver-smoke Vendor/root.key
```

Tests: example.com A, a DNSSEC-valid answer at dnssec.works, and deliberately
bogus dnssec-failed.org. The last must be marked bogus, not merely time out.
The bridge cancels requests after 15 seconds and caps in-flight queries at 128
per context. Further lookups wait in a queue of up to 512, oldest first; a
queued lookup older than 10 seconds fails instead of taking a slot. Only a full
queue fails a lookup immediately.

Nothing polls while idle. The resolver wakes on libunbound's result descriptor
(`ub_fd`) and ticks once a second only while lookups are in flight, to enforce
the 15-second deadline. lwIP's timers run every 250 ms only while a TCP
connection (including TIME-WAIT) exists, and every 30 seconds otherwise.

## Physical-device resolver test (no VPN)
Tap **Test recursion and DNSSEC**, keeping the app open. A Debug build also
supports `--resolver-smoke`, which runs these three fixed test names on launch
and writes `Documents/resolver-smoke.json`. This hook is compiled out of Release.
It never enables the VPN or exports real query history.

```sh
xcrun devicectl --timeout 25 device process launch --device "$DEVICE_ID" \
  local.pocketdns.app -- --resolver-smoke
# Once the on-screen test finishes:
xcrun devicectl --timeout 25 device copy from --device "$DEVICE_ID" \
  --domain-type appDataContainer --domain-identifier local.pocketdns.app \
  --source Documents/resolver-smoke.json --destination .build/iphone-smoke.json
```

## Manual tunnel test — opt in on the phone
1. First verify the no-VPN resolver test. Avoid a network needed for urgent work.
2. Tap **Enable experimental local VPN**, read the warning, and approve iOS's
   VPN configuration prompt yourself. Another active VPN may be displaced.
3. Open an uncached domain in Safari. Return and refresh tunnel counters.
   Saved enable state or a VPN icon alone does not prove DNS reached Unbound.
4. Confirm ordinary traffic remains direct and capture/test UDP/TCP/IPv6
   behaviour before claiming system-wide coverage. Apps using independent
   encrypted DNS remain outside the guarantee.
5. Tap **Stop local VPN**, or turn it off in iOS Settings → VPN.

The agent did not enable the VPN. A signed build or resolver test is not a
successful packet-tunnel test. Simulator testing is also unverified: the Mac
reported CoreSimulator 1174.9.2 older than required 1174.21.0. No service was
killed or system installation changed to work around that.

## Release gates still open
- Physical-device UDP->TCP fallback validation (tunnel TCP verified 0.3.1), full EDNS
  semantics and correct filtering of DNSSEC records for non-DO clients.
- Real-device native IPv6/NAT64 egress, DNS64 client compatibility, path changes,
  captive portals, sleep/wake,
  cancellation/start-stop races, memory/energy measurements and overnight tests.
- Persistent RFC5011 trust-anchor maintenance; the bundled IANA DS records are
  bootstrap material, not a permanent unattended trust-anchor update solution.
- App Group configuration, rule compiler/catalogue, safe list updates and optional
  query history, after resolver reliability.
- Dependency/licensing audit, app icons/accessibility/UI verification, distribution
  review and Apple's DNS-only packet-tunnel policy risk.

## TCP wire tests (no phone/VPN required)

lwIP source: `lwip-tcpip/lwip`, tag `STABLE-2_2_1_RELEASE`, vendored unchanged.
Source archive SHA-256: `ce0b7461c0ad9602c376f0bf07c5eb7253b48c7bf66f011c6bf3e2a96731c539`.
Licence: BSD-3-Clause; notice bundled in both targets under `Notices/`.

```sh
mkdir -p .build/tcp
xcrun clang -dynamiclib -ITCPBridge -IVendor/lwip-STABLE-2_2_1_RELEASE/src/include \
  TCPBridge/TCPBridge.c Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/*.c \
  Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/ipv4/*.c \
  Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/ipv6/*.c \
  -o .build/tcp/libpockettcp.dylib
python3 Tests/tcp-wire.py .build/tcp/libpockettcp.dylib
```

Linux: replace `xcrun clang -dynamiclib` with `cc -shared -fPIC`, use `.so`.
After installation, stop/start the VPN manually so the new extension loads.
On the phone, test `dig +tcp @198.18.0.1 example.com` and a large DNSSEC
answer using TCP. Verify `tcpAccepted` increments in tunnel diagnostics.
A Mac querying 198.18.0.1 does not test the phone's tunnel.

## Network-aware egress tests — version 0.3

On the build Mac, run `Scripts/test-network.sh` after building macOS dependencies.
This covers policy selection, RFC6052 prefix extraction/rejection, actual
libunbound options, lifecycle cancellation/recovery, in-flight query migration,
exactly-once callbacks, deferred timeout fallback, live monitored DNSSEC/AAAA,
and TCP wire regressions. Debug-only lifecycle injection hooks are absent from
Release. `NWPathMonitor` and resolver/TCP state do not share mutable state across
queues; diagnostics are collected asynchronously.

Network updates are debounced 300 ms. Replacing a context resets its caches and
resubmits outstanding requests, avoiding old-network sockets/reachability data.
Results from obsolete NAT64 discovery are ignored using a path revision.
Darwin `getaddrinfo` runs off the resolver queue, but the OS call is not itself
cancellable. NAT64 options are missing from libunbound 1.26.3's programmatic
setter: a validated, mode-0600 temporary config is parsed then unlinked. No
persistent config, resolv.conf or forwarder is read. Failure is explicit.

The Mac's current IPv6 path cannot reach the probed public root DNS servers.
A raw dual-stack smoke test reproduced the invalid-DNSSEC timeout. The monitored
resolver gates that IPv6 path off and passes all live smoke cases. This does not
constitute a positive native IPv6 or NAT64 connectivity test.

Unsigned iPhone builds (no provisioning or installation):

```sh
for config in Debug Release; do
  xcodebuild -project PocketDNS.xcodeproj -scheme PocketDNS \
    -sdk iphoneos -configuration "$config" -derivedDataPath DerivedDataIPv6 \
    CODE_SIGNING_ALLOWED=NO build
done
```

Deep Dig is not a full dig shell. Its documented query is
`example.com A @198.18.0.1`; `dig +tcp ...` was parsed as a hostname. Do not
repeat that as a Deep Dig TCP test. A terminal dig invocation remains valid,
or add an explicit in-app TCP probe in a future milestone.

## Verification screen — 0.3.1 (build 5)

Tap **Run verification** with the app in the foreground and a stable network.
It does not enable/restart the VPN. With an already connected tunnel, it sends
DNS-over-TCP to both synthetic IPv4/IPv6 destinations, handles split length
prefixes/payloads, and checks the transaction, question, NOERROR, no truncation,
and a complete A answer. Each connection has a 20-second deadline. These are
client-to-tunnel transport tests, not proof of recursive TCP upstream or automatic
UDP-to-TCP retry. On-phone execution remains unverified until installed and run.

Next, fresh isolated Unbound contexts test IPv4-only and native IPv6-only
recursion, valid DNSSEC and deliberately broken DNSSEC. No path monitoring,
family fallback, NAT64 synthesis or forwarder is used in those test contexts;
production tunnel resolver policy is untouched. A failed IPv6-only test is
reported as failure, not a successful fallback. Allow about three minutes on an
unreachable network; keep the app open and do not switch networks during a run.
Public test domains only; results are displayed locally and can be copied.

Diagnostics now split rejected traffic into unsupported/malformed IP/UDP,
UDP DNS, and TCP DNS. These broad parser categories do not identify a specific
unsupported DNS feature. lwIP-internal packet drops are not included in these
Swift rejection counters. Expected DNSSEC rejection still contributes to the
existing resolver `failures` counter; that counter is not purely outages.

User-reported 0.3 manual smoke tests passed for AAAA, expected bogus-DNSSEC
SERVFAIL followed by normal resolution, Wi-Fi/cellular, sleep/wake and airplane
mode recovery. These are not overnight, NAT64 or TCP verification.

0.3.1 implementation validation on the build Mac: 21 Swift tests passed (including
four verification-response tests); `Scripts/test-network.sh` passed NAT64/config,
resolver lifecycle/live DNSSEC/AAAA, and IPv4/IPv6 TCP wire regressions. Unsigned
Debug and Release iphoneos builds succeeded. Simulator/CoreDevice framework
mismatch warnings persist on this Mac; no host repair was attempted. UI and
on-phone verification results remain untested. No signing or installation done.

At the user's subsequent explicit deployment request, 0.3.1 build 5 was signed
on the build Mac through remote exec and installed successfully on the paired physical
iPhone using SSH devicectl (installation receipt confirmed). The agent did not launch the app, enable or restart
the VPN, or run the on-phone verification. Stop/start the VPN manually to load
the new extension, then run Verification while keeping the app foregrounded.

0.3.1 on-phone verification (user-run, 2026-12-18): tunnel TCP passed on both
198.18.0.1 and fd71:706f:636b::1. On cellular, isolated IPv4-only and IPv6-only
recursion passed, including valid DNSSEC and rejection of dnssec-failed.org. On
home Wi-Fi, IPv4-only passed but IPv6-only failed all three queries (rcode not
yet surfaced); cause undiagnosed, treated as network-dependent. NAT64 untested:
cellular is dual-stack, and no NAT64 lab network is available yet (deferred).

## Long-running stability diagnostics

The tunnel uses real recursive queries as a passive watchdog. Three resolver
timeouts in 60 seconds without an intervening NOERROR or NXDOMAIN reply can
rebuild the local resolver (at most once per five minutes in the running
tunnel). Dual-stack timeout handling still tries IPv4 first. Path changes reset
the timeout evidence. No synthetic DNS probes or upstream forwarding are added.
A failed watchdog rebuild keeps the existing context. The watchdog cannot
recover an extension that was killed or a resolver queue that has stopped
processing callbacks entirely.

Debug → Stability log shows up to 64 local events, including start/stop, path
configuration, IPv4 fallback and watchdog outcomes. It can be read with the
tunnel off. The log excludes names, DNS packets and addresses and is excluded
from backup. On the phone, watch for overnight failures and repeated recovery
during lock/sleep, Wi-Fi/cellular switches and airplane mode. A connected status
does not prove queries are succeeding.
