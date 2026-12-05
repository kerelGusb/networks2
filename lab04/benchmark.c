#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <openssl/rand.h>

#include "benchmark.h"

#define RUNS 5
#define CONNECTIONS 100
#define MESSAGES 10000
#define MESSAGE_SIZE 1024

static double now(void)
{
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0)
        handleErrors("clock failed");
    return time.tv_sec + time.tv_nsec / 1e9;
}

static Session connect_peer(EVP_PKEY *identity, const char *name,
                             const char *known, const char *ip, const char *port, int listener)
{
    Session peer = {.connection = -1};

    if (ip)
        open_connection(&peer, ip, port);
    else {
        peer.connection = accept(listener, NULL, NULL);
        if (peer.connection < 0)
            handleErrors("accept failed");
    }

    handshake(&peer, identity, name, known, ip != NULL);
    return peer;
}

static void disconnect_peer(Session *peer, int client)
{
    unsigned char data[CAP];
    size_t n;
    if (client)
        send_record(peer, CLOSE, (const unsigned char *)"", 0);
    if (read_record(peer, data, &n) != CLOSE)
        handleErrors("expected CLOSE");
    if (!client)
        send_record(peer, CLOSE, (const unsigned char *)"", 0);
    close_session(peer);
}

static void summary(FILE *file, const double rates[RUNS], const char *unit)
{
    double mean = 0, variance = 0;
    for (int i = 0; i < RUNS; i++)
        mean += rates[i] / RUNS;
    for (int i = 0; i < RUNS; i++)
        variance += (rates[i] - mean) * (rates[i] - mean) / RUNS;
    fprintf(file, "Mean: %.6f %s\nVariance: %.9g (%s)^2\n\n", mean, unit, variance, unit);
}

void benchmark(EVP_PKEY *identity, const char *name,
               const char *known, const char *ip, const char *port)
{
    int listener = -1;
    if (!ip) {
        char *end;
        long number = strtol(port, &end, 10);
        if (!*port || *end || number < 1 || number > 65535)
            handleErrors("invalid port");
        listener = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((uint16_t)number),
                                      .sin_addr.s_addr = htonl(INADDR_ANY)};
        if (listener < 0 || setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
            bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1) != 0)
            handleErrors("listen failed");
        fprintf(stderr, "Benchmark server ready on port %s\n", port);
    }

    Session peer = connect_peer(identity, name, known, ip, port, listener);
    disconnect_peer(&peer, ip != NULL);
    if (freopen("/dev/null", "w", stdout) == NULL)
        handleErrors("cannot hide handshake logs");

    FILE *file = NULL;
    double rates[RUNS];
    if (ip) {
        file = fopen("benchmark-results.txt", "a");
        if (!file)
            handleErrors("cannot open benchmark-results.txt");
        fprintf(file, "Protocol: custom\nConnections: %d per run\n", CONNECTIONS);
        fprintf(stderr, "Testing connections...\n");
    }

    for (int run = 0; run < RUNS; run++) {
        double start = now();
        for (int i = 0; i < CONNECTIONS; i++) {
            peer = connect_peer(identity, name, known, ip, port, listener);
            disconnect_peer(&peer, ip != NULL);
        }
        double seconds = now() - start;
        rates[run] = CONNECTIONS / seconds;
        if (ip)
            fprintf(file, "Run %d: %.6f s, %.6f connections/s\n", run + 1, seconds, rates[run]);
    }
    if (ip) {
        summary(file, rates, "connections/s");
        fprintf(file, "Messages: %d per run, %d bytes each\n", MESSAGES, MESSAGE_SIZE);
        fprintf(stderr, "Testing messages...\n");
    }

    peer = connect_peer(identity, name, known, ip, port, listener);
    unsigned char *messages = NULL;
    if (ip) {
        messages = OPENSSL_malloc(MESSAGES * MESSAGE_SIZE);
        if (!messages)
            handleErrors("cannot allocate messages");
    }
    for (int run = 0; run < RUNS; run++) {
        if (ip && RAND_bytes(messages, MESSAGES * MESSAGE_SIZE) != 1)
            handleErrors("random generation failed");
        unsigned char data[CAP];
        size_t n;
        double start = now();
        for (int i = 0; i < MESSAGES; i++) {
            if (ip)
                send_record(&peer, DATA, messages + i * MESSAGE_SIZE, MESSAGE_SIZE);
            else if (read_record(&peer, data, &n) != DATA || n != MESSAGE_SIZE)
                handleErrors("expected a 1024-byte message");
        }
        if (ip) {
            if (read_record(&peer, data, &n) != DATA || n != 0)
                handleErrors("expected acknowledgement");
        } else
            send_record(&peer, DATA, (const unsigned char *)"", 0);
        double seconds = now() - start;
        rates[run] = MESSAGES / seconds;
        if (ip)
            fprintf(file, "Run %d: %.6f s, %.6f messages/s\n", run + 1, seconds, rates[run]);
    }
    disconnect_peer(&peer, ip != NULL);
    OPENSSL_free(messages);
    if (ip) {
        summary(file, rates, "messages/s");
        if (fclose(file) != 0)
            handleErrors("cannot save results");
        fprintf(stderr, "Results saved to benchmark-results.txt\n");
    } else
        close(listener);
}
