#pragma once
#include <stdint.h>
#include <stddef.h>
/* Pure RFC6052 prefix extraction from two OS-synthesized IPv4-literal addresses.
   Returns 1 only when both probes identify the same supported prefix. */
int pr_nat64_extract(const uint8_t a[16], const uint8_t b[16], char *prefix, size_t size);
/* Darwin getaddrinfo(AI_DEFAULT), no hardcoded public DNS or prefix.
   Blocking: call only on a dedicated discovery queue, never the resolver queue. */
int pr_nat64_discover(char *prefix, size_t size);
