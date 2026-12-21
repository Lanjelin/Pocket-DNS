#pragma once
#include <stdint.h>
#include <stddef.h>
typedef struct pr_resolver pr_resolver;
typedef void (*pr_callback)(void *user, uint64_t token, int error, const uint8_t *wire, size_t length, int secure, int bogus);
pr_resolver *pr_create(const char *anchors, char *error, size_t error_size);
pr_resolver *pr_create_network(const char *anchors, int ipv4, int ipv6, const char *nat64_prefix, char *error, size_t error_size);
int pr_submit(pr_resolver *, const char *name, int type, uint64_t token, void *user, pr_callback callback);
int pr_submit_budget(pr_resolver *, const char *name, int type, uint64_t token, void *user, pr_callback callback, double seconds);
void pr_poll(pr_resolver *);
void pr_destroy(pr_resolver *);
const char *pr_version(void);
/* Maximum in-flight lookups per resolver; pr_submit returns -100 beyond it. */
int pr_capacity(void);
/* Readable when results are ready; call pr_poll then. Closed by pr_destroy. */
int pr_fd(pr_resolver *);

#include "../TCPBridge/TCPBridge.h"

#include "NAT64.h"
