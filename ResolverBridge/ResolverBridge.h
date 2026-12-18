#pragma once
#include <stdint.h>
#include <stddef.h>
typedef struct pr_resolver pr_resolver;
typedef void (*pr_callback)(void *user, uint64_t token, int error, const uint8_t *wire, size_t length, int secure, int bogus);
pr_resolver *pr_create(const char *anchors, char *error, size_t error_size);
pr_resolver *pr_create_network(const char *anchors, int ipv4, int ipv6, const char *nat64_prefix, char *error, size_t error_size);
int pr_submit(pr_resolver *, const char *name, int type, uint64_t token, void *user, pr_callback callback);
void pr_poll(pr_resolver *);
void pr_destroy(pr_resolver *);
const char *pr_version(void);

#include "../TCPBridge/TCPBridge.h"

#include "NAT64.h"
