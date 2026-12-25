# Building Pocket DNS

This covers building, signing, testing and how the resolver and tunnel work
internally. For what the app does, see [README.md](README.md).

## Requirements
- A Mac with Xcode (iOS 17 SDK or later), the command-line tools, `make`,
  Perl and `curl`. No Homebrew packages are needed.
- Python 3 (the project generator has no dependencies and also runs on Linux).
- A **paid Apple Developer Program membership**. The Packet Tunnel Network
  Extension and App Groups are not available to free personal teams.
- A physical iPhone on iOS 17 or later. The tunnel cannot be tested in the
  Simulator.

## 1. Use your own identifiers
Bundle IDs and the App Group must be registered to your team. Replace these
values before the first build:

| Value | Where |
|---|---|
| `local.pocketdns.app` (app) | `Scripts/generate-project.py` |
| `local.pocketdns.app.tunnel` (extension) | `Scripts/generate-project.py`, `App/PocketDNSApp.swift` (`providerID`) |
| `group.local.pocketdns` (App Group) | `Scripts/generate-project.py` (entitlements), `Shared/FilterStore.swift` |

The extension ID must start with the app ID. The generator writes both
`Entitlements.plist` files and the `Info.plist` files. If you publish a fork,
also point `AppLinks` in `App/Settings.swift` (source, feedback, privacy) at
your repository.

## 2. Build the dependencies
```sh
./Scripts/build-deps.sh iphoneos      # Unbound + OpenSSL for the device
./Scripts/build-deps.sh macosx        # optional: for the Mac test suite
```
The script downloads pinned Unbound 1.26.3 and OpenSSL 3.5.10 release
tarballs, verifies their SHA-256, and builds static libraries into
`Vendor/<sdk>/`. It writes only inside `.build/` and `Vendor/`, installs
nothing globally, and applies no patches. Licence notices are copied to
`Vendor/Notices/`. lwIP 2.2.1 is vendored unchanged as source in
`Vendor/lwip-STABLE-2_2_1_RELEASE` (archive SHA-256
`ce0b7461c0ad9602c376f0bf07c5eb7253b48c7bf66f011c6bf3e2a96731c539`).

To update a dependency, change version, URL and checksum deliberately; never
point at a moving "latest" archive.

## 3. Generate the Xcode project
```sh
DEVELOPMENT_TEAM=<your team ID> python3 Scripts/generate-project.py
```
The project file is generated and committed without a team. Passing
`DEVELOPMENT_TEAM` keeps your team in your local copy; you can also select
the team in Xcode under Signing & Capabilities. The default build number
lives in the generator (`CURRENT_PROJECT_VERSION`).

## 4. Build and install
Open `PocketDNS.xcodeproj`, select the PocketDNS scheme and your iPhone, and
run. From the command line:

```sh
xcodebuild -project PocketDNS.xcodeproj -scheme PocketDNS -sdk iphoneos \
  -configuration Release -derivedDataPath DerivedDataSigned \
  -destination 'generic/platform=iOS' DEVELOPMENT_TEAM="$TEAM_ID" \
  -allowProvisioningUpdates build
xcrun devicectl device install app --device "$DEVICE_ID" \
  DerivedDataSigned/Build/Products/Release-iphoneos/PocketDNS.app
```
`xcrun devicectl list devices` shows device IDs. After installing a new
build, turn Local DNS off and on so iOS loads the new tunnel extension.

For TestFlight, archive in Xcode (Product → Archive) and upload to App Store
Connect. Set the same build number on both targets.

## 5. Test
```sh
swift test                 # portable protocol, filter, stats tests (macOS or Linux)
./Scripts/test-network.sh  # macOS: NAT64, Unbound config, resolver lifecycle,
                           # burst queueing, live DNSSEC, TCP wire tests
```
`test-network.sh` needs `build-deps.sh macosx` first and makes live DNS
queries to public test domains (example.com, dnssec.works and the
deliberately broken dnssec-failed.org). It does not enable a VPN, sign or
install anything.

The TCP wire test also runs on Linux: build the bridge with
`cc -shared -fPIC` instead of `xcrun clang -dynamiclib` (see the script).

On the phone, **Settings → Diagnostics → Resolver test** checks recursion and DNSSEC without
the VPN, and **Settings → Diagnostics → Verification** tests TCP through the running tunnel
plus isolated IPv4-only and IPv6-only recursion. A Debug build launched with
`--resolver-smoke` runs the resolver test at start-up and writes
`Documents/resolver-smoke.json`; this hook is compiled out of Release.

## How it works

### Tunnel
The Packet Tunnel extension routes only two synthetic resolver addresses,
`198.18.0.1` and `fd71:706f:636b::1`, and sets them as the DNS servers with
an empty match domain, so all system DNS goes to the extension. No other
traffic is routed. Saved Wi-Fi and cellular DNS settings are not changed.

- **UDP DNS** is parsed in Swift. **TCP DNS** uses lwIP 2.2.1's raw API
  (`TCPBridge/`), serialized on the tunnel's queue: split length prefixes,
  pipelining, retransmission and half-close are supported. Client queries are
  capped at 4096 bytes, connections at 16, idle connections at about 30 s.
- UDP answers respect the client's advertised size and set TC when they
  don't fit; the client then retries over TCP (up to 65535 bytes).
- EDNS options (cookies, padding, client subnet) are accepted and ignored.
  Replies keep EDNS and DNSSEC records when the client asked for them.
- The CD (checking disabled) bit is echoed but **validation still runs**;
  bogus data is always SERVFAIL.
- Queries that can't be served get an explicit reply instead of silence:
  FORMERR (malformed), BADVERS (EDNS version ≠ 0), REFUSED (non-IN class),
  NOTIMP (ANY, zone transfers, other opcodes).
- IP fragments and IPv6 extension headers are not supported.

### Resolver
- libunbound runs in-process in thread mode (never fork), with no forwarder
  and no `resolv.conf`: it recurses from the root servers itself.
- Root trust anchors ship in `Vendor/root.key` (KSK-2017 and KSK-2024).
  Automatic RFC 5011 rollover tracking is not implemented; a future root key
  change needs an app update.
- Up to 128 lookups are in flight per context; up to 512 more wait in a
  queue. A queued lookup older than 10 s fails, and every lookup is cancelled
  after 15 s including queue time and network changes.
- Nothing polls while idle: the resolver wakes on libunbound's result
  descriptor (`ub_fd`) and ticks once a second only while lookups are pending.
  lwIP timers run every 250 ms only while connections exist, including\n  TIME-WAIT. The first packet after idle rebases the lwIP clock.

### Network changes and egress
`NWPathMonitor` selects how Unbound reaches the internet (debounced 300 ms):

- IPv4 path: IPv4 recursion.
- Dual stack: IPv4 first while IPv6 is probed against root servers (1.5 s per
  endpoint). IPv6 is enabled only after a valid reply. Three timeouts within
  a minute without a usable reply trigger IPv4-only recovery, subject to
  the watchdog cooldown. Expired requests are never restarted.
- IPv6 only: native IPv6, plus NAT64 egress when iOS reveals a NAT64 prefix
  (all six RFC 6052 prefix lengths are checked; the well-known prefix is
  never assumed). NAT64 options are not settable through libunbound's API, so
  a validated, mode-0600 temporary config is parsed and deleted.
- Offline: pending lookups fail explicitly; the resolver recovers on the next
  usable path.

Replacing the resolver context resets its cache and resubmits in-flight
lookups with exactly-once callbacks. DNS64 answer synthesis for client apps is
**not** implemented, so IPv4-only destinations may fail on IPv6-only networks.

### Watchdog and stability log
Real queries act as a passive watchdog: three resolver timeouts within 60 s,
with no successful reply in between, rebuild the resolver (at most once per
five minutes). Path changes reset this evidence. No synthetic probes are sent.
**Settings → Diagnostics → Stability log** keeps the last 200 tunnel events (start/stop, path
changes, fallbacks, watchdog actions) without names, packets or addresses.

### Filtering
The app downloads and compiles lists; the extension maps the compiled file
read-only from the App Group and reloads on request. Supported: hosts files,
plain domain lists and adblock-style domain rules (`||example.com^`,
`@@` exceptions, `$important`, wildcards). Regex rules, `$client`,
`$dnstype`, `$dnsrewrite` and IP rewrites are skipped and counted. Blocked
names get `0.0.0.0` / `::` (no data for other types). Filtering applies
before the resolver cache, so newly blocked names take effect immediately.

### Data kept on the device
- Recent queries: up to 500 (wire replies over 4 KiB retain only the header and question), tunnel memory only, gone when the tunnel stops.
- Statistics: hourly counts for 48 h (queries, blocked, answered, timed out,
  DNSSEC rejected, other failures, DNSSEC-signed, reply-time histogram). No
  names. "Answered" means NOERROR or NXDOMAIN; SERVFAIL and REFUSED count as
  failures. The home screen shows the median reply time.
- Stability log: last 200 events. No names or addresses.
- Filter settings, downloaded lists and the compiled filter.

Statistics and the stability log are excluded from backup.

## Known gaps
- No RFC 5011 trust-anchor maintenance (see Resolver).
- No DNS64 synthesis; NAT64 egress is lightly tested on real networks.
- Long-running battery and memory measurements are still open.
- Apple's guidance (TN3120) discourages packet tunnels used only to intercept
  DNS; App Review acceptance is not established.

## Testing optional tips

In Xcode, choose Product → Scheme → Edit Scheme → Run → Options → StoreKit
Configuration → Coffee.storekit. Run from Xcode and open Settings → About →
Buy me a coffee. Test both prices, cancellation, repeated tips and pending
approval. These local transactions do not charge anyone. Set the configuration
back to None before testing the App Store sandbox.

For distribution create two consumable products in App Store Connect:
`coffee.small` (US $0.99) and `coffee.large` (US $4.99). Supply localized
names and descriptions. The app displays Apple's prices, not the test file's.
The catalog is not bundled with the app. Forks need their own products.
