#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <sys/stat.h>

#include "protocol.h"
#include "benchmark.h"

static void display(Session *session, const unsigned char *data, size_t n)
{
    printf("%s: ", session->peer_name);
    fwrite(data, 1, n, stdout);
    putchar('\n');
}

static void chat(Session *session)
{
    unsigned char data[CAP];
    char line[2050];

    for (;;) {
        struct pollfd fds[2] = {{session->connection, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        int ready;

        do {
            ready = poll(fds, 2, -1);
        } while (ready < 0 && errno == EINTR);

        if (ready <= 0)
            handleErrors("poll failed");

        if (fds[0].revents) {
            size_t n;

            if (read_record(session, data, &n) == CLOSE) {
                send_record(session, CLOSE, (const unsigned char *)"", 0);

                return;
            }

            display(session, data, n);
        } else if (fds[1].revents) {
            if (!fgets(line, sizeof(line), stdin) || strcmp(line, "/quit\n") == 0) {
                send_record(session, CLOSE, (const unsigned char *)"", 0);

                size_t n;

                while (read_record(session, data, &n) != CLOSE)
                    display(session, data, n);

                return;
            }

            size_t n = strcspn(line, "\n");
            if (n > 2048)
                handleErrors("message exceeds 2048 bytes");

            send_record(session, DATA, (const unsigned char *)line, n);
        }
    }
}

int main(int argc, char **argv)
{
    Session session = {.connection = -1};
    EVP_PKEY *identity = NULL;

    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    int keygen = argc == 4 && strcmp(argv[1], "keygen") == 0;
    int server = argc == 7 && strcmp(argv[1], "server") == 0;
    int client = argc == 8 && strcmp(argv[1], "client") == 0;
    int bench_server = argc == 7 && strcmp(argv[1], "bench-server") == 0;
    int bench_client = argc == 8 && strcmp(argv[1], "bench-client") == 0;
    server |= bench_server;
    client |= bench_client;

    if (!keygen && !server && !client) {
        puts("Usage:\n  chat keygen PRIVATE PUBLIC\n"
             "  chat server PORT NAME PRIVATE PUBLIC KNOWN_DIR\n"
             "  chat client IP PORT NAME PRIVATE PUBLIC KNOWN_DIR\n"
             "  chat bench-server PORT NAME PRIVATE PUBLIC KNOWN_DIR\n"
             "  chat bench-client IP PORT NAME PRIVATE PUBLIC KNOWN_DIR");

        return EXIT_FAILURE;
    }

    int first = client ? 4 : 3;

    if (!keygen)
        if (!valid_name(argv[first]))
            handleErrors("invalid user name");

    char *password = getpass("Private key password: ");
    if (password == NULL || !*password)
        handleErrors("empty password");

    if (keygen)
        generate(argv[2], argv[3], password);
    else
        identity = load_keys(argv[first + 1], argv[first + 2], password);

    OPENSSL_cleanse(password, strlen(password));

    if (keygen)
        return EXIT_SUCCESS;

    const char *known = argv[first + 3];
    if (mkdir(known, 0700) != 0 && errno != EEXIST)
        handleErrors("cannot create trust directory");

    if (bench_server || bench_client) {
        benchmark(identity, argv[first], known,
                  client ? argv[2] : NULL, argv[client ? 3 : 2]);
        EVP_PKEY_free(identity);
        return EXIT_SUCCESS;
    }

    open_connection(&session, client ? argv[2] : NULL, argv[client ? 3 : 2]);
    handshake(&session, identity, argv[first], known, client);
    chat(&session);

    close_session(&session);
    EVP_PKEY_free(identity);

    puts("Connection closed normally");

    return EXIT_SUCCESS;
}
