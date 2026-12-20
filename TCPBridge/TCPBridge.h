#pragma once
#include <stdint.h>
#include <stddef.h>
/* All calls and callbacks must run on the tunnel's serial state queue. */
typedef void (*pt_output)(void *, const uint8_t *, size_t, int);
typedef void (*pt_query)(void *, uint64_t, const uint8_t *, size_t);
int pt_start(void *, pt_output, pt_query);
void pt_input(const uint8_t *, size_t);
void pt_tick(void);
int pt_busy(void);
void pt_answer(uint64_t, const uint8_t *, size_t);
void pt_stop(void);
