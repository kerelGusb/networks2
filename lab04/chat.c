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
#include <sys/time.h>
#include <arpa/inet.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#define CAP 4096
#define HELLO 98
#define AUTH 3
#define DATA 4
#define CLOSE 5

static int connection = -1;
static EVP_PKEY *identity;
static unsigned char tx[112], rx[112], exchange_hash[64], session_id[64];
static uint64_t sent, received;
static char peer_name[33];

static void require(int ok, const char *message)
{
    if (ok)
        return;

    fprintf(stderr, "Error: %s. Connection closed.\n", message);

    if (connection >= 0)
        close(connection);

    exit(EXIT_FAILURE);
}

static EVP_PKEY *new_key(int type)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(type, NULL);

    require(ctx && EVP_PKEY_keygen_init(ctx) == 1 &&
            EVP_PKEY_keygen(ctx, &key) == 1, "key generation failed");

    EVP_PKEY_CTX_free(ctx);

    return key;
}

static void raw_key(EVP_PKEY *key, unsigned char *out)
{
    size_t n = 32;

    require(EVP_PKEY_get_raw_public_key(key, out, &n) == 1 && n == 32, "invalid public key");
}

static void generate(const char *private_file, const char *public_file, char *password)
{
    EVP_PKEY *key = new_key(EVP_PKEY_ED25519);

    FILE *f = fopen(private_file, "wx");
    require(f != NULL, "cannot create private key (file must not exist)");

    require(PEM_write_PKCS8PrivateKey(f, key, EVP_aes_256_cbc(),
                                    password, (int)strlen(password), NULL, NULL) == 1,
            "cannot encrypt private key");
    require(fclose(f) == 0, "cannot save private key");

    f = fopen(public_file, "wx");
    require(f != NULL, "cannot create public key (file must not exist)");

    require(PEM_write_PUBKEY(f, key) == 1, "cannot write public key");
    require(fclose(f) == 0, "cannot save public key");

    EVP_PKEY_free(key);

    puts("Ed25519 key pair saved. Private key is encrypted with your password.");
}

static void load_keys(const char *private_file, const char *public_file, char *password)
{
    FILE *f = fopen(private_file, "r");
    require(f != NULL, "cannot open private key");

    identity = PEM_read_PrivateKey(f, NULL, NULL, password);
    fclose(f);
    require(identity != NULL, "wrong password or invalid private key");

    f = fopen(public_file, "r");
    require(f != NULL, "cannot open public key");

    EVP_PKEY *pub = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    fclose(f);

    require(pub && EVP_PKEY_is_a(identity, "ED25519") && EVP_PKEY_eq(identity, pub) == 1,
            "public and private Ed25519 keys do not match");

    EVP_PKEY_free(pub);
}

static int valid_name(const char *name)
{
    size_t n = strlen(name);

    if (!n || n > 32 || name[0] == '.')
        return 0;

    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)name[i]) && name[i] != '_' && name[i] != '-' && name[i] != '.')
            return 0;

    return 1;
}

static void fingerprint(const char *label, const unsigned char *key)
{
    unsigned char hash[32];

    SHA256(key, 32, hash);

    printf("%s SHA256: ", label);

    for (int i = 0; i < 32; i++)
        printf("%02x", hash[i]);

    putchar('\n');
}

static int trust(const char *path, const unsigned char *key)
{
    unsigned char old[33];
    FILE *f = fopen(path, "rb");

    if (f) {
        size_t n = fread(old, 1, sizeof(old), f);
        int ok = !ferror(f) && n == 32;

        fclose(f);
        require(ok, "invalid trust file");

        if (CRYPTO_memcmp(old, key, 32) == 0) {
            printf("Known key: %s\n", peer_name);

            return 0;
        }

        printf("WARNING: PUBLIC KEY CHANGED for %s\n", peer_name);
        fingerprint("Old", old);
    } else {
        require(errno == ENOENT, "cannot read trust file");
        printf("Unknown user: %s\n", peer_name);
    }

    fingerprint("New", key);
    printf("Trust this key? Type yes: ");

    char answer[16];
    require(fgets(answer, sizeof(answer), stdin) && strcmp(answer, "yes\n") == 0,
            "public key rejected");

    return 1;
}

static void transfer(void *data, size_t n, int writing)
{
    unsigned char *p = data;

    while (n) {
        ssize_t count = writing ? send(connection, p, n, 0) : recv(connection, p, n, 0);

        if (count < 0 && errno == EINTR)
            continue;

        require(count > 0, "TCP error, unexpected disconnect or timeout");

        p += count;
        n -= (size_t)count;
    }
}

static void send_frame(unsigned char *data, size_t n)
{
    uint32_t length = htonl((uint32_t)n);

    transfer(&length, 4, 1);
    transfer(data, n, 1);
}

static size_t read_frame(unsigned char *data)
{
    uint32_t length;

    transfer(&length, 4, 0);

    size_t n = ntohl(length);
    require(n > 0 && n <= CAP, "invalid frame length");

    transfer(data, n, 0);

    return n;
}

static void put_number(unsigned char *out, uint64_t value)
{
    for (int i = 7; i >= 0; i--) {
        out[i] = (unsigned char)value;
        value >>= 8;
    }
}

static uint64_t get_number(const unsigned char *in)
{
    uint64_t value = 0;

    for (int i = 0; i < 8; i++)
        value = (value << 8) | in[i];

    return value;
}

static void hmac(const unsigned char *key, const unsigned char *data, size_t n, unsigned char *out)
{
    unsigned int length;

    require(HMAC(EVP_sha512(), key, 64, data, n, out, &length) && length == 64, "HMAC failed");
}

static int cipher(int encrypting, const unsigned char *key, const unsigned char *iv,
                  const unsigned char *in, int n, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first, last;

    require(ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv, encrypting) == 1 &&
            EVP_CipherUpdate(ctx, out, &first, in, n) == 1 &&
            EVP_CipherFinal_ex(ctx, out + first, &last) == 1, "AES operation failed");

    EVP_CIPHER_CTX_free(ctx);

    return first + last;
}

static void tag(const unsigned char *key, const unsigned char *frame, size_t n, unsigned char *out)
{
    unsigned char input[CAP + 68];
    uint32_t length = htonl((uint32_t)(n + 64));

    memcpy(input, frame[0] == AUTH ? exchange_hash : session_id, 64);
    memcpy(input + 64, &length, 4);
    memcpy(input + 68, frame, n);

    hmac(key + 32, input, n + 68, out);
}

static void send_record(int type, const unsigned char *plain, size_t n)
{
    unsigned char frame[CAP], iv_input[24], iv_hash[64];

    require(n <= 2048 && sent != UINT64_MAX, "message too long or sequence exhausted");

    frame[0] = (unsigned char)type;
    put_number(frame + 1, sent);

    memcpy(iv_input, tx + 96, 16);
    memcpy(iv_input + 16, frame + 1, 8);
    hmac(tx + 32, iv_input, sizeof(iv_input), iv_hash);
    memcpy(frame + 9, iv_hash, 16);

    int count = cipher(1, tx, frame + 9, plain, (int)n, frame + 25);

    tag(tx, frame, (size_t)count + 25, frame + count + 25);

    send_frame(frame, (size_t)count + 89);
    sent++;
}

static int read_record(unsigned char *plain, size_t *size)
{
    unsigned char frame[CAP], expected[64];

    size_t n = read_frame(frame);
    require(n >= 105 && (n - 89) % 16 == 0, "invalid encrypted frame");

    int type = frame[0];
    require(received != UINT64_MAX && get_number(frame + 1) == received, "wrong sequence number");
    require(received == 0 ? type == AUTH : (type == DATA || type == CLOSE), "unexpected message type");

    tag(rx, frame, n - 64, expected);
    require(CRYPTO_memcmp(expected, frame + n - 64, 64) == 0, "HMAC verification failed");

    int count = cipher(0, rx, frame + 9, frame + 25, (int)n - 89, plain);
    require(count <= 2048 && (type != CLOSE || count == 0), "invalid plaintext length");

    *size = (size_t)count;
    received++;

    return type;
}

static void handshake(const char *name, const char *known, int client)
{
    unsigned char local[HELLO] = {1, 1}, remote[CAP], own_kex[33] = {2}, peer_kex[CAP];
    unsigned char transcript[262], secret[32], keys[224];
    unsigned char auth[96], other_auth[CAP], signed_data[97];
    char path[512];
    size_t n;

    puts("1. Exchanging identities and checking trust");

    memcpy(local + 2, name, strlen(name));
    raw_key(identity, local + 34);
    require(RAND_bytes(local + 66, 32) == 1, "random generator failed");

    if (client)
        send_frame(local, HELLO);

    n = read_frame(remote);
    require(n == HELLO && remote[0] == 1 && remote[1] == 1, "invalid HELLO or protocol version");

    if (!client)
        send_frame(local, HELLO);

    memcpy(peer_name, remote + 2, 32);
    require(valid_name(peer_name) && strcmp(name, peer_name) != 0, "invalid peer name");

    for (size_t i = strlen(peer_name); i < 32; i++)
        require(remote[2 + i] == 0, "invalid name padding");

    require(snprintf(path, sizeof(path), "%s/%s.key", known, peer_name) < (int)sizeof(path), "trust path too long");
    int save_key = trust(path, remote + 34);

    puts("2. X25519 key exchange and HKDF-SHA512");

    EVP_PKEY *ephemeral = new_key(EVP_PKEY_X25519);
    raw_key(ephemeral, own_kex + 1);

    if (client)
        send_frame(own_kex, 33);

    n = read_frame(peer_kex);
    require(n == 33 && peer_kex[0] == 2, "invalid key exchange message");

    if (!client)
        send_frame(own_kex, 33);

    memcpy(transcript, client ? local : remote, HELLO);
    memcpy(transcript + 98, client ? remote : local, HELLO);
    memcpy(transcript + 196, client ? own_kex : peer_kex, 33);
    memcpy(transcript + 229, client ? peer_kex : own_kex, 33);
    SHA512(transcript, sizeof(transcript), exchange_hash);

    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_kex + 1, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(ephemeral, NULL);
    n = sizeof(secret);

    require(peer && ctx && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
            EVP_PKEY_derive(ctx, secret, &n) == 1 && n == 32, "ECDH failed");

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(ephemeral);

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    n = sizeof(keys);

    require(ctx && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha512()) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_salt(ctx, exchange_hash, 64) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_key(ctx, secret, 32) == 1 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx, (const unsigned char *)"lab04", 5) == 1 &&
            EVP_PKEY_derive(ctx, keys, &n) == 1 && n == sizeof(keys), "HKDF failed");

    EVP_PKEY_CTX_free(ctx);

    memcpy(tx, keys + (client ? 0 : 112), 112);
    memcpy(rx, keys + (client ? 112 : 0), 112);

    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(keys, sizeof(keys));

    puts("3. Confirming identities with encrypted Ed25519 signatures");

    require(RAND_bytes(auth, 32) == 1, "random generator failed");

    memcpy(signed_data, exchange_hash, 64);
    signed_data[64] = client ? 1 : 2;
    memcpy(signed_data + 65, auth, 32);

    EVP_MD_CTX *sign_ctx = EVP_MD_CTX_new();
    n = 64;

    require(sign_ctx && EVP_DigestSignInit(sign_ctx, NULL, NULL, NULL, identity) == 1 &&
            EVP_DigestSign(sign_ctx, auth + 32, &n, signed_data, sizeof(signed_data)) == 1 && n == 64,
            "signature failed");

    EVP_MD_CTX_free(sign_ctx);

    if (client)
        send_record(AUTH, auth, sizeof(auth));

    require(read_record(other_auth, &n) == AUTH && n == 96, "invalid authentication message");

    signed_data[64] = client ? 2 : 1;
    memcpy(signed_data + 65, other_auth, 32);

    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, remote + 34, 32);
    sign_ctx = EVP_MD_CTX_new();

    require(peer && sign_ctx && EVP_DigestVerifyInit(sign_ctx, NULL, NULL, NULL, peer) == 1 &&
            EVP_DigestVerify(sign_ctx, other_auth + 32, 64, signed_data, sizeof(signed_data)) == 1,
            "identity signature verification failed");

    EVP_MD_CTX_free(sign_ctx);
    EVP_PKEY_free(peer);

    if (!client)
        send_record(AUTH, auth, sizeof(auth));

    memcpy(session_id, client ? auth : other_auth, 32);
    memcpy(session_id + 32, client ? other_auth : auth, 32);

    if (save_key) {
        FILE *f = fopen(path, "wb");
        require(f != NULL, "cannot save trusted key");
        require(fwrite(remote + 34, 1, 32, f) == 32 && fclose(f) == 0, "cannot save trusted key");
    }

    printf("4. Connected to %s. Enter messages; /quit disconnects.\n", peer_name);
}

static void display(const unsigned char *data, size_t n)
{
    printf("%s: ", peer_name);
    fwrite(data, 1, n, stdout);
    putchar('\n');
}

static void chat(void)
{
    unsigned char data[CAP];
    char line[2050];

    for (;;) {
        struct pollfd fds[2] = {{connection, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        int ready;

        do {
            ready = poll(fds, 2, -1);
        } while (ready < 0 && errno == EINTR);

        require(ready > 0, "poll failed");

        if (fds[0].revents) {
            size_t n;

            if (read_record(data, &n) == CLOSE) {
                send_record(CLOSE, (const unsigned char *)"", 0);

                return;
            }

            display(data, n);
        } else if (fds[1].revents) {
            if (!fgets(line, sizeof(line), stdin) || strcmp(line, "/quit\n") == 0) {
                send_record(CLOSE, (const unsigned char *)"", 0);

                size_t n;

                while (read_record(data, &n) != CLOSE)
                    display(data, n);

                return;
            }

            size_t n = strcspn(line, "\n");
            require(n <= 2048, "message exceeds 2048 bytes");

            send_record(DATA, (const unsigned char *)line, n);
        }
    }
}

static void open_connection(const char *ip, const char *port)
{
    char *end;
    long number = strtol(port, &end, 10);
    require(*port && !*end && number > 0 && number <= 65535, "invalid port");

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)number);
    address.sin_addr.s_addr = htonl(INADDR_ANY);

    if (ip)
        require(inet_pton(AF_INET, ip, &address.sin_addr) == 1, "invalid IPv4 address");

    connection = socket(AF_INET, SOCK_STREAM, 0);
    require(connection >= 0, "socket failed");

    if (ip) {
        printf("Connecting to %s:%s\n", ip, port);
        require(connect(connection, (struct sockaddr *)&address, sizeof(address)) == 0, "connect failed");
    } else {
        int one = 1;
        require(setsockopt(connection, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0, "setsockopt failed");

        require(bind(connection, (struct sockaddr *)&address, sizeof(address)) == 0 &&
                listen(connection, 1) == 0, "bind/listen failed");

        printf("Waiting on port %s\n", port);

        int incoming = accept(connection, NULL, NULL);
        require(incoming >= 0, "accept failed");

        close(connection);
        connection = incoming;
    }

    struct timeval timeout = {120, 0};
    require(setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
            setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0, "cannot set timeout");

    puts("TCP connection established");
}

int main(int argc, char **argv)
{
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    int keygen = argc == 4 && strcmp(argv[1], "keygen") == 0;
    int server = argc == 7 && strcmp(argv[1], "server") == 0;
    int client = argc == 8 && strcmp(argv[1], "client") == 0;

    if (!keygen && !server && !client) {
        puts("Usage:\n  chat keygen PRIVATE PUBLIC\n"
             "  chat server PORT NAME PRIVATE PUBLIC KNOWN_DIR\n"
             "  chat client IP PORT NAME PRIVATE PUBLIC KNOWN_DIR");

        return EXIT_FAILURE;
    }

    int first = client ? 4 : 3;

    if (!keygen)
        require(valid_name(argv[first]), "invalid user name");

    char *password = getpass("Private key password: ");
    require(password && *password, "empty password");

    if (keygen)
        generate(argv[2], argv[3], password);
    else
        load_keys(argv[first + 1], argv[first + 2], password);

    OPENSSL_cleanse(password, strlen(password));

    if (keygen)
        return EXIT_SUCCESS;

    const char *known = argv[first + 3];
    require(mkdir(known, 0700) == 0 || errno == EEXIST, "cannot create trust directory");

    open_connection(client ? argv[2] : NULL, argv[client ? 3 : 2]);
    handshake(argv[first], known, client);
    chat();

    close(connection);
    EVP_PKEY_free(identity);

    OPENSSL_cleanse(tx, sizeof(tx));
    OPENSSL_cleanse(rx, sizeof(rx));

    puts("Connection closed normally");

    return EXIT_SUCCESS;
}
