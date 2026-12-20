#!/bin/bash
# Read-only networking tests: no VPN activation, signing, install or host changes.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .build/tests .build/tcp
swift test
xcrun clang -IResolverBridge ResolverBridge/NAT64.c Tests/nat64-prefix.c -o .build/tests/nat64-prefix
.build/tests/nat64-prefix
xcrun clang -IResolverBridge -IVendor/macosx/include Tests/resolver-config.c \
  -LVendor/macosx/lib -lunbound -lssl -lcrypto -lexpat -o .build/tests/resolver-config
.build/tests/resolver-config Vendor/root.key
xcrun clang -c -IResolverBridge -IVendor/macosx/include ResolverBridge/ResolverBridge.c -o .build/tests/resolver.o
xcrun clang -c -IResolverBridge ResolverBridge/NAT64.c -o .build/tests/nat64.o
xcrun swiftc -D DEBUG -swift-version 5 -import-objc-header ResolverBridge/ResolverBridge.h \
  Shared/Resolver.swift Shared/FilterStore.swift Shared/QueryStats.swift Shared/EgressPolicy.swift Shared/IPv6Probe.swift Shared/DNSMessage.swift \
  Tests/resolver-lifecycle.swift .build/tests/resolver.o .build/tests/nat64.o \
  -LVendor/macosx/lib -lunbound -lssl -lcrypto -lexpat -o .build/tests/resolver-lifecycle
.build/tests/resolver-lifecycle Vendor/root.key
xcrun clang -dynamiclib -ITCPBridge -IVendor/lwip-STABLE-2_2_1_RELEASE/src/include \
  TCPBridge/TCPBridge.c Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/*.c \
  Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/ipv4/*.c \
  Vendor/lwip-STABLE-2_2_1_RELEASE/src/core/ipv6/*.c -o .build/tcp/libpockettcp.dylib
python3 Tests/tcp-wire.py .build/tcp/libpockettcp.dylib
