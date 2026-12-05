#ifndef LAB04_BENCHMARK_H
#define LAB04_BENCHMARK_H

#include "protocol.h"

void benchmark(EVP_PKEY *identity, const char *name,
               const char *known, const char *ip, const char *port);

#endif
