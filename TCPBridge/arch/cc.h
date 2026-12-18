#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#define LWIP_RAND() ((uint32_t)arc4random())
#define LWIP_PLATFORM_DIAG(x) do { } while(0)
#define LWIP_PLATFORM_ASSERT(x) abort()
