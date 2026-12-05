#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "protocol.h"

static void dump_hex(const unsigned char *data, size_t n)
{
    if (!n)
        puts("        (empty)");
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0)
            printf("        ");
        printf("%02x ", data[i]);
        if (i % 16 == 15 || i + 1 == n)
            putchar('\n');
    }
}

static void dump_wire(const char *direction, const char *action,
                       const unsigned char *wire, size_t n)
{
    printf("\n%s %s\n", direction, action);
    printf("    Size: %zu bytes\n", n);
    puts("    Hex dump:");
    dump_hex(wire, n);
}

static int input_line(char *line, size_t capacity)
{
    if (!fgets(line, (int)capacity, stdin))
        return 0;

    size_t n = strcspn(line, "\n");
    if (line[n] != '\n' && !feof(stdin)) {
        int c;
        while ((c = getchar()) != '\n' && c != EOF) {
        }
        puts("Input line is too long");
        line[0] = 0;
        return -1;
    }
    line[n] = 0;
    if (n && line[n - 1] == '\r')
        line[n - 1] = 0;
    return 1;
}

static int number_arg(const char **text, int base, unsigned long limit,
                       unsigned long *value)
{
    while (isspace((unsigned char)**text))
        (*text)++;
    if (**text == '-')
        return 0;

    char *end;
    errno = 0;
    *value = strtoul(*text, &end, base);
    if (end == *text || errno || *value > limit)
        return 0;
    *text = end;
    return 1;
}

static int end_args(const char *text)
{
    while (isspace((unsigned char)*text))
        text++;
    return *text == 0;
}

static int edit_wire(const char *direction, unsigned char *wire, size_t n)
{
    char line[64];

    for (;;) {
        printf("\n%s Relay action [Enter=forward; show; set OFFSET HEX; quit]: ",
                direction);
        int result = input_line(line, sizeof(line));
        if (!result || strcmp(line, "quit") == 0)
            return 0;
        if (result < 0)
            continue;
        if (!*line || strcmp(line, "send") == 0)
            return 1;
        if (strcmp(line, "show") == 0) {
            dump_wire(direction, "CURRENT", wire, n);
            continue;
        }

        if (strncmp(line, "set ", 4) == 0) {
            const char *args = line + 4;
            unsigned long offset, byte;
            if (!number_arg(&args, 10, (unsigned long)(n - 1), &offset) ||
                !number_arg(&args, 16, 255, &byte) || !end_args(args)) {
                puts("Expected a byte offset and a hexadecimal byte, e.g. set 5 02");
                continue;
            }
            wire[offset] = (unsigned char)byte;
        } else {
            puts("Unknown command");
            continue;
        }
        puts("Frame changed; type show to inspect or press Enter to forward");
    }
}

static void write_wire(Session *session, const unsigned char *wire, size_t n)
{
    while (n) {
        ssize_t count = send(session->connection, wire, n, 0);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            handleErrors("relay send failed");
        wire += count;
        n -= (size_t)count;
    }
}

static void relay_raw(Session *a, Session *b)
{
    Session *peers[2] = {a, b};
    const char *directions[2] = {"A->B", "B->A"};

    puts("Raw relay ready");
    for (;;) {
        struct pollfd fds[2] = {{a->connection, POLLIN, 0}, {b->connection, POLLIN, 0}};
        int ready;
        do {
            ready = poll(fds, 2, -1);
        } while (ready < 0 && errno == EINTR);
        if (ready <= 0)
            handleErrors("relay poll failed");

        for (int i = 0; i < 2; i++) {
            if (!fds[i].revents)
                continue;

            unsigned char wire[CAP + 4], peek;
            ssize_t count;
            do {
                count = recv(peers[i]->connection, &peek, 1, MSG_PEEK);
            } while (count < 0 && errno == EINTR);
            if (!count) {
                printf("Relay stopped: %c closed TCP\n", i == 0 ? 'A' : 'B');
                return;
            }
            if (count < 0)
                handleErrors("relay receive failed");

            size_t n = read_frame(peers[i], wire + 4, CAP);
            uint32_t header = htonl((uint32_t)n);
            memcpy(wire, &header, 4);
            n += 4;
            dump_wire(directions[i], "RX", wire, n);
            if (!edit_wire(directions[i], wire, n))
                return;
            dump_wire(directions[i], "TX", wire, n);
            write_wire(peers[1 - i], wire, n);
        }
    }
}

static int edit_plaintext(const char *direction, unsigned char *data, size_t *n)
{
    char line[2048 + 16];

    for (;;) {
        printf("\n%s Plaintext action [Enter=forward; show; edit TEXT; quit]: ", direction);
        int result = input_line(line, sizeof(line));
        if (!result || strcmp(line, "quit") == 0)
            return 0;
        if (result < 0)
            continue;
        if (!*line || strcmp(line, "send") == 0)
            return 1;
        if (strcmp(line, "show") == 0) {
            printf("\n%s CURRENT - current plaintext (not forwarded)\n", direction);
            printf("    Size: %zu bytes\n", *n);
            printf("    Message: ");
            fwrite(data, 1, *n, stdout);
            putchar('\n');
            continue;
        }
        if (strncmp(line, "edit ", 5) == 0 || strcmp(line, "edit") == 0) {
            const char *text = line + (line[4] ? 5 : 4);
            size_t length = strlen(text);
            if (length > 2048) {
                puts("Message exceeds 2048 bytes");
                continue;
            }
            memcpy(data, text, length);
            *n = length;
        } else {
            puts("Unknown command");
            continue;
        }
        puts("Plaintext changed; type show to inspect or press Enter to forward");
    }
}

static void start_decryption(Session *a, Session *b, EVP_PKEY *identity)
{
    unsigned char a_hello[HELLO], b_hello[HELLO];
    unsigned char as_a[HELLO], as_b[HELLO];

    receive_hello(a, a_hello);
    make_hello(a->peer_name, identity, as_a);
    send_frame(b, as_a, sizeof(as_a));
    receive_hello(b, b_hello);
    if (strcmp(a->peer_name, b->peer_name) == 0)
        handleErrors("peer names must be different");
    make_hello(b->peer_name, identity, as_b);
    send_frame(a, as_b, sizeof(as_b));

    printf("Impersonating %s for %s and %s for %s\n",
            b->peer_name, a->peer_name, a->peer_name, b->peer_name);
    fingerprint("Original A key", a_hello + 34);
    fingerprint("Original B key", b_hello + 34);
    fingerprint("Substituted M key", as_a + 34);

    puts("Authenticating channel A-M");
    complete_handshake(a, identity, as_b, a_hello, 0);
    puts("Authenticating channel M-B");
    complete_handshake(b, identity, as_a, b_hello, 1);
    puts("MITM ready: two independently authenticated channels");
}

static void relay_decrypted(Session *a, Session *b)
{
    Session *peers[2] = {a, b};
    const char *directions[2] = {"A->B", "B->A"};
    int closed[2] = {0, 0}, close_sent[2] = {0, 0};
    uint64_t number = 0;

    while (!closed[0] || !closed[1]) {
        struct pollfd fds[2] = {
            {closed[0] ? -1 : a->connection, POLLIN, 0},
            {closed[1] ? -1 : b->connection, POLLIN, 0}
        };
        int ready;
        do {
            ready = poll(fds, 2, -1);
        } while (ready < 0 && errno == EINTR);
        if (ready <= 0)
            handleErrors("relay poll failed");

        for (int i = 0; i < 2; i++) {
            if (!fds[i].revents)
                continue;

            unsigned char data[CAP];
            size_t n;
            int type = read_record(peers[i], data, &n);
            if (type == CLOSE) {
                printf("Close %s\n", directions[i]);
                closed[i] = 1;
                for (int j = 0; j < 2; j++)
                    if (!close_sent[j]) {
                        send_record(peers[j], CLOSE, (const unsigned char *)"", 0);
                        close_sent[j] = 1;
                    }
                continue;
            }

            printf("\n[%llu %s plaintext bytes=%zu]\n", (unsigned long long)++number,
                    directions[i], n);
            fwrite(data, 1, n, stdout);
            putchar('\n');
            if (close_sent[0] || close_sent[1]) {
                puts("Discarded while closing channels");
                continue;
            }
            if (!edit_plaintext(directions[i], data, &n)) {
                for (int j = 0; j < 2; j++) {
                    send_record(peers[j], CLOSE, (const unsigned char *)"", 0);
                    close_sent[j] = 1;
                }
                continue;
            }
            send_record(peers[1 - i], DATA, data, n);
            printf("Forwarded %s: %zu plaintext bytes\n", directions[i], n);
        }
    }
}

int main(int argc, char **argv)
{
    int raw = argc == 5 && strcmp(argv[1], "1") == 0;
    int decrypted = argc == 7 && strcmp(argv[1], "2") == 0;
    if (!raw && !decrypted) {
        puts("Usage:\n  mitm 1 LISTEN_PORT SERVER_IP SERVER_PORT\n"
             "  mitm 2 LISTEN_PORT SERVER_IP SERVER_PORT PRIVATE PUBLIC");
        return EXIT_FAILURE;
    }

    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    Session a = {.connection = -1}, b = {.connection = -1};
    EVP_PKEY *identity = NULL;
    if (decrypted) {
        char *password = getpass("Private key password: ");
        if (password == NULL || !*password)
            handleErrors("empty password");
        identity = load_keys(argv[5], argv[6], password);
        OPENSSL_cleanse(password, strlen(password));
    }

    open_connection(&a, NULL, argv[2]);
    open_connection(&b, argv[3], argv[4]);
    if (raw)
        relay_raw(&a, &b);
    else {
        start_decryption(&a, &b, identity);
        relay_decrypted(&a, &b);
    }

    close_session(&a);
    close_session(&b);
    EVP_PKEY_free(identity);
    puts("MITM connections closed");
    return EXIT_SUCCESS;
}
