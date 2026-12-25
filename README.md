# Pocket DNS

<p align="center">
  <img src="App/Assets.xcassets/AppIcon.appiconset/AppIcon.png" alt="Pocket DNS logo" width="128">
</p>

Your own DNS resolver, running on your iPhone.

Pocket DNS runs [Unbound](https://nlnetlabs.nl/projects/unbound/) by NLnet
Labs inside the app. Instead of sending every lookup to your provider's or a
public DNS service, the iPhone finds the answers itself, checks them with
DNSSEC, and can block ads and trackers with the same lists AdGuard Home and
Pi-hole use. No server, account or subscription.

> **Status: experimental.** Pocket DNS works for daily use on the
> developer's phone, but it is young software. If something stops resolving,
> tap **Stop DNS** or turn it off in iOS Settings → VPN.

## What it does
- **Recursive resolver on the device.** Unbound asks the root, top-level and
  authoritative name servers directly, and caches answers on the phone. No
  third-party DNS provider sees your full lookup history.
- **DNSSEC validation, always on.** Answers for signed domains are checked;
  forged or broken answers are rejected instead of used.
- **Blocklists.** Pick lists from the AdGuard catalogue, add any hosts file,
  domain list or adblock-style list by URL, and write your own block and
  allow rules. Blocked names resolve to `0.0.0.0` / `::`.
- **Recent queries.** Search the last 500 lookups and block or allow a domain
  with a swipe. Kept in memory only.
- **At-a-glance statistics** (optional): queries, blocked, answered and
  typical reply time for the last 24 hours.
- **Works across networks.** Wi-Fi, cellular, IPv4, IPv6 and switching
  between them; DNS over UDP and TCP.

## How it works
iOS lets apps provide a "VPN" (a packet tunnel). Pocket DNS uses one, but
**only DNS goes through it**: the tunnel claims two private resolver
addresses and sets them as the phone's DNS servers. Your web, app and
streaming traffic is not routed through Pocket DNS and is not slowed down.

```
apps ──DNS──▶ Pocket DNS tunnel ──▶ Unbound (on the phone) ──▶ root / TLD /
                    │                                         authoritative servers
                    └─ blocklists apply here
apps ──everything else──▶ directly to the internet, as usual
```

While Pocket DNS is on, the VPN icon shows in the status bar. That is how
iOS displays any packet tunnel; it does not mean your traffic is encrypted.

## Privacy
- **Optional tips:** Settings → About → Buy me a coffee offers one-time tips.
  Apple handles prices and purchases through StoreKit. No DNS data is included
  in purchase requests. All features are free with or without a tip.
- **No Pocket DNS servers.** There is nothing to log in to and nothing that
  collects your data. No analytics, no crash reporting, no remote logging.
- **What leaves the phone:** DNS questions, sent by Unbound straight to the
  name servers responsible for each domain. When you update blocklists, the
  app downloads them from their publishers (the catalogue comes from
  AdGuard's HostlistsRegistry on GitHub).
- **What is stored on the phone:** your filter settings and lists, hourly
  query *counts* for 48 hours, and a short log of tunnel events. **No domain
  names are written to storage.** Recent queries live only in memory and
  disappear when the tunnel stops. Counts and the event log are excluded from
  backups.

## Safety and limits
- **DNS is not encrypted.** Recursive lookups travel as ordinary DNS, so your
  network operator can still see which names are looked up (as with most DNS
  today). DNSSEC proves answers are genuine; it does not hide them. Many large
  sites don't sign their domains, so they can't be validated.
- **Some apps bypass it.** Apps with their own encrypted DNS (DNS over HTTPS)
  don't use the system resolver.
- **One VPN at a time.** iOS runs one VPN configuration at a time; turning on
  Pocket DNS replaces another active VPN, and vice versa.
- **If iOS stops the tunnel**, the phone falls back to your network's normal
  DNS. Pocket DNS is not a kill switch.
- **Networks that block DNS** to the internet (some corporate or hotel
  networks) prevent recursion. Turn Pocket DNS off there.
- **IPv6-only networks:** Pocket DNS can reach name servers through NAT64,
  but does not synthesize IPv6 addresses (DNS64) for apps, so IPv4-only
  services may not load. Most Wi-Fi and mobile networks are dual-stack or
  IPv4 and are unaffected; this is only lightly tested on IPv6-only networks.
- **Root key updates** need an app update; automatic trust-anchor tracking is
  not implemented yet.

## Install
- **TestFlight (beta):** [join the Pocket DNS beta](https://testflight.apple.com/join/3SpAKha9).
  Install Apple's TestFlight app first, then open the link on your iPhone.
- **Build it yourself:** see [BUILDING.md](BUILDING.md). You need a Mac with
  Xcode and a paid Apple Developer membership: iOS only allows packet-tunnel
  apps to be signed by paid developer accounts.

## Using it
1. Tap **Enable DNS**, read the introduction and tap **Get started** to allow the VPN configuration the first time.
2. Optional: open **Filters**, turn on filtering and choose lists from
   **Browse catalogue**, or add your own.
3. **Recent queries** lets you search by domain and filter blocked, failed
   or slow queries. Pull to refresh, hold to copy, or swipe to block or allow.
4. Tap the **Settings** gear to clear history or turn recording off.
   Turning it off clears history without resetting aggregate statistics.
5. **Settings → Diagnostics** has counters, a lookup and port test, the
   stability log and resolver tests, useful when reporting a problem.

Tap the statistics card for a breakdown of the last 24 hours. An amber
warning means repeated failures across several domain suffixes. This can
indicate a restrictive network, not necessarily a DNS block. Two consecutive
successful lookups clear the warning. No queries are forwarded elsewhere.

**Filters → Check domain** tests saved rules locally, showing the matching
list and pattern. You can pause filtering for five minutes without stopping
DNS. Restarting the tunnel ends the pause. List dates come from cached
downloads; copies at least a week old are highlighted after updating.

## Building
Short version, on a Mac:

```sh
./Scripts/build-deps.sh iphoneos
DEVELOPMENT_TEAM=<team> python3 Scripts/generate-project.py
open PocketDNS.xcodeproj
```
Change the bundle IDs and App Group to your own first. Full instructions,
tests and internals: [BUILDING.md](BUILDING.md).

## Credits and licences
- [Unbound](https://github.com/NLnetLabs/unbound) by NLnet Labs —
  BSD-3-Clause. Pocket DNS is independent and not affiliated with NLnet Labs.
- [OpenSSL](https://www.openssl.org/) — Apache-2.0.
- [lwIP](https://savannah.nongnu.org/projects/lwip/) (TCP/IP stack) —
  BSD-3-Clause.
- Blocklist catalogue: [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry);
  each list has its own licence and maintainer.

Their licence texts ship in the app under `Notices/`. Pocket DNS's own code
is released under the [MIT License](LICENSE).
