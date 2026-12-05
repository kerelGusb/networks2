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
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/opensslv.h>

#if !OPENSSL_VERSION_PREREQ(3, 5)
#error "OpenSSL 3.5 or newer is required for ML-KEM-768"
#endif

#include "protocol.h"

void handleErrors(const char *info)
{
    ERR_print_errors_fp(stderr);
    fprintf(stderr, "Error: %s. Connection closed.\n", info);

    exit(EXIT_FAILURE);
}

static EVP_PKEY *new_key(const char *algorithm)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);

    if (pctx == NULL)
        handleErrors("keygen ctx");
    if (EVP_PKEY_keygen_init(pctx) != 1)
        handleErrors("keygen init");
    if (EVP_PKEY_keygen(pctx, &pkey) != 1)
        handleErrors("key generation failed");

    EVP_PKEY_CTX_free(pctx);

    return pkey;
}

static void pubkey_put(EVP_PKEY *pkey, unsigned char *pubkey)
{
    size_t pubkey_len = 32;

    if (EVP_PKEY_get_raw_public_key(pkey, pubkey, &pubkey_len) != 1)
        handleErrors("get public key");
    if (pubkey_len != 32)
        handleErrors("invalid public key length");
}

void generate(const char *private_file, const char *public_file, char *password)
{
    EVP_PKEY *pkey = new_key("ED25519");

    FILE *private_key_file = fopen(private_file, "wx");
    if (private_key_file == NULL)
        handleErrors("cannot create private key (file must not exist)");

    if (PEM_write_PKCS8PrivateKey(private_key_file, pkey, EVP_aes_256_cbc(),
                                 password, (int)strlen(password), NULL, NULL) != 1)
        handleErrors("cannot encrypt private key");
    if (fclose(private_key_file) != 0)
        handleErrors("cannot save private key");

    FILE *public_key_file = fopen(public_file, "wx");
    if (public_key_file == NULL)
        handleErrors("cannot create public key (file must not exist)");

    if (PEM_write_PUBKEY(public_key_file, pkey) != 1)
        handleErrors("cannot write public key");
    if (fclose(public_key_file) != 0)
        handleErrors("cannot save public key");

    EVP_PKEY_free(pkey);

    puts("Ed25519 key pair saved. Private key is encrypted with your password.");
}

EVP_PKEY *load_keys(const char *private_file, const char *public_file, char *password)
{
    FILE *private_key_file = fopen(private_file, "rb");
    if (private_key_file == NULL)
        handleErrors("cannot open private key");

    EVP_PKEY *identity = PEM_read_PrivateKey(private_key_file, NULL, NULL, password);
    fclose(private_key_file);
    if (identity == NULL)
        handleErrors("wrong password or invalid private key");

    FILE *public_key_file = fopen(public_file, "rb");
    if (public_key_file == NULL)
        handleErrors("cannot open public key");

    EVP_PKEY *public_key = PEM_read_PUBKEY(public_key_file, NULL, NULL, NULL);
    fclose(public_key_file);

    if (public_key == NULL)
        handleErrors("cannot load public key");
    if (!EVP_PKEY_is_a(identity, "ED25519") || EVP_PKEY_eq(identity, public_key) != 1)
        handleErrors("public and private Ed25519 keys do not match");

    EVP_PKEY_free(public_key);

    return identity;
}

static void kem_pubkey_put(EVP_PKEY *pkey, unsigned char *pubkey)
{
    size_t pubkey_len = MLKEM_PUBLIC_LEN;

    if (EVP_PKEY_get_raw_public_key(pkey, pubkey, &pubkey_len) != 1)
        handleErrors("get ML-KEM public key");
    if (pubkey_len != MLKEM_PUBLIC_LEN)
        handleErrors("invalid ML-KEM public key length");
}

static void kem_encapsulate(const unsigned char *pubkey,
                            unsigned char *ciphertext, unsigned char *secret)
{
    EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL,
                                                       pubkey, MLKEM_PUBLIC_LEN);
    if (peer_key == NULL)
        handleErrors("ML-KEM peer public key");

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer_key, NULL);
    if (ctx == NULL)
        handleErrors("encapsulate ctx");
    if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1)
        handleErrors("encapsulate init");

    size_t ciphertext_len = 0, secret_len = 0;
    if (EVP_PKEY_encapsulate(ctx, NULL, &ciphertext_len, NULL, &secret_len) != 1)
        handleErrors("encapsulate lengths");
    if (ciphertext_len != MLKEM_CIPHERTEXT_LEN || secret_len != MLKEM_SECRET_LEN)
        handleErrors("invalid ML-KEM output lengths");

    if (EVP_PKEY_encapsulate(ctx, ciphertext, &ciphertext_len, secret, &secret_len) != 1)
        handleErrors("ML-KEM encapsulate");
    if (ciphertext_len != MLKEM_CIPHERTEXT_LEN || secret_len != MLKEM_SECRET_LEN)
        handleErrors("invalid ML-KEM output lengths");

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer_key);
}

static void kem_decapsulate(EVP_PKEY *pkey, const unsigned char *ciphertext,
                            unsigned char *secret)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL)
        handleErrors("decapsulate ctx");
    if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1)
        handleErrors("decapsulate init");

    size_t secret_len = 0;
    if (EVP_PKEY_decapsulate(ctx, NULL, &secret_len, ciphertext, MLKEM_CIPHERTEXT_LEN) != 1)
        handleErrors("decapsulate length");
    if (secret_len != MLKEM_SECRET_LEN)
        handleErrors("invalid ML-KEM secret length");

    if (EVP_PKEY_decapsulate(ctx, secret, &secret_len, ciphertext, MLKEM_CIPHERTEXT_LEN) != 1)
        handleErrors("ML-KEM decapsulate");
    if (secret_len != MLKEM_SECRET_LEN)
        handleErrors("invalid ML-KEM secret length");

    EVP_PKEY_CTX_free(ctx);
}

static void derive_keys(unsigned char *secret, size_t secret_len,
                        unsigned char *salt, size_t salt_len,
                        unsigned char *derived, size_t derived_len)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL)
        handleErrors("hkdf");

    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL)
        handleErrors("kctx");

    char digest[] = "SHA512";
    char info[] = "lab04-v3-ML-KEM-768";
    OSSL_PARAM params[5], *p = params;

    *p++ = OSSL_PARAM_construct_utf8_string("digest", digest, 0);
    *p++ = OSSL_PARAM_construct_octet_string("salt", salt, salt_len);
    *p++ = OSSL_PARAM_construct_octet_string("key", secret, secret_len);
    *p++ = OSSL_PARAM_construct_octet_string("info", info, sizeof(info) - 1);
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_CTX_set_params(kctx, params) != 1)
        handleErrors("hkdf params");
    if (EVP_KDF_derive(kctx, derived, derived_len, NULL) != 1)
        handleErrors("hkdf derive");

    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
}

static void sign_message(EVP_PKEY *private_key,
                         const unsigned char *msg, size_t msg_len,
                         unsigned char *sig)
{
    size_t sig_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
        handleErrors("sign ctx new");
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, private_key) != 1)
        handleErrors("sign init");
    if (EVP_DigestSign(ctx, NULL, &sig_len, msg, msg_len) != 1)
        handleErrors("sig len");
    if (sig_len != 64)
        handleErrors("invalid Ed25519 signature length");
    if (EVP_DigestSign(ctx, sig, &sig_len, msg, msg_len) != 1)
        handleErrors("sign");
    if (sig_len != 64)
        handleErrors("invalid Ed25519 signature length");

    EVP_MD_CTX_free(ctx);
}

static void verify_message(EVP_PKEY *public_key,
                           const unsigned char *msg, size_t msg_len,
                           const unsigned char *sig, size_t sig_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
        handleErrors("verify ctx new");
    if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, public_key) != 1)
        handleErrors("verify init");
    if (EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) != 1)
        handleErrors("identity signature verification failed");

    EVP_MD_CTX_free(ctx);
}

int valid_name(const char *name)
{
    size_t n = strlen(name);

    if (!n || n > 32 || name[0] == '.')
        return 0;

    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)name[i]) && name[i] != '_' && name[i] != '-' && name[i] != '.')
            return 0;

    return 1;
}

void fingerprint(const char *label, const unsigned char *key)
{
    unsigned char hash[32];

    SHA256(key, 32, hash);

    printf("%s SHA256: ", label);

    for (int i = 0; i < 32; i++)
        printf("%02x", hash[i]);

    putchar('\n');
}

int trust_key(Session *session, const char *path, const unsigned char *key)
{
    unsigned char old[33];
    FILE *f = fopen(path, "rb");

    if (f) {
        size_t n = fread(old, 1, sizeof(old), f);
        int ok = !ferror(f) && n == 32;

        fclose(f);
        if (!ok)
            handleErrors("invalid trust file");

        if (CRYPTO_memcmp(old, key, 32) == 0) {
            printf("Known key: %s\n", session->peer_name);

            return 0;
        }

        printf("WARNING: PUBLIC KEY CHANGED for %s\n", session->peer_name);
        fingerprint("Old", old);
    } else {
        if (errno != ENOENT)
            handleErrors("cannot read trust file");
        printf("Unknown user: %s\n", session->peer_name);
    }

    fingerprint("New", key);
    printf("Trust this key? Type yes: ");

    char answer[16];
    if (!fgets(answer, sizeof(answer), stdin) || strcmp(answer, "yes\n") != 0)
        handleErrors("public key rejected");

    return 1;
}

static void transfer(Session *session, void *data, size_t n, int writing)
{
    unsigned char *p = data;

    while (n) {
        ssize_t count = writing ? send(session->connection, p, n, 0) : recv(session->connection, p, n, 0);

        if (count < 0 && errno == EINTR)
            continue;

        if (count <= 0)
            handleErrors("TCP error, unexpected disconnect or timeout");

        p += count;
        n -= (size_t)count;
    }
}

void send_frame(Session *session, unsigned char *data, size_t n)
{
    uint32_t length = htonl((uint32_t)n);

    transfer(session, &length, 4, 1);
    transfer(session, data, n, 1);
}

size_t read_frame(Session *session, unsigned char *data, size_t capacity)
{
    uint32_t length;

    transfer(session, &length, 4, 0);

    size_t n = ntohl(length);
    if (n == 0 || n > CAP || n > capacity)
        handleErrors("invalid frame length");

    transfer(session, data, n, 0);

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
    unsigned int hmac_len;

    if (HMAC(EVP_sha512(), key, 64, data, n, out, &hmac_len) == NULL)
        handleErrors("HMAC failed");
    if (hmac_len != 64)
        handleErrors("invalid HMAC length");
}

static int encrypt(const unsigned char *plaintext, int plaintext_len,
                    const unsigned char *key, const unsigned char *iv,
                    unsigned char *ciphertext)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, ciphertext_len;

    if (ctx == NULL)
        handleErrors("encrypt ctx");
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1)
        handleErrors("encrypt init");
    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1)
        handleErrors("encrypt");
    ciphertext_len = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1)
        handleErrors("encrypt final");
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    return ciphertext_len;
}

static int decrypt(const unsigned char *ciphertext, int ciphertext_len,
                    const unsigned char *key, const unsigned char *iv,
                    unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, plaintext_len;

    if (ctx == NULL)
        handleErrors("decrypt ctx");
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1)
        handleErrors("decrypt init");
    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1)
        handleErrors("decrypt");
    plaintext_len = len;
    if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1)
        handleErrors("decrypt final");
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    return plaintext_len;
}

static void tag(Session *session, const unsigned char *key, const unsigned char *frame, size_t n, unsigned char *out)
{
    unsigned char input[CAP + 68];
    uint32_t length = htonl((uint32_t)(n + 64));

    memcpy(input, frame[0] == AUTH ? session->exchange_hash : session->session_id, 64);
    memcpy(input + 64, &length, 4);
    memcpy(input + 68, frame, n);

    hmac(key + 32, input, n + 68, out);
}

void send_record(Session *session, int type, const unsigned char *plain, size_t n)
{
    unsigned char frame[CAP], iv_input[24], iv_hash[64];

    if (n > 2048 || session->sent == UINT64_MAX)
        handleErrors("message too long or sequence exhausted");

    frame[0] = (unsigned char)type;
    put_number(frame + 1, session->sent);

    memcpy(iv_input, session->tx + 96, 16);
    memcpy(iv_input + 16, frame + 1, 8);
    hmac(session->tx + 32, iv_input, sizeof(iv_input), iv_hash);
    memcpy(frame + 9, iv_hash, 16);

    int count = encrypt(plain, (int)n, session->tx, frame + 9, frame + 25);

    tag(session, session->tx, frame, (size_t)count + 25, frame + count + 25);

    send_frame(session, frame, (size_t)count + 89);
    session->sent++;
}

int read_record(Session *session, unsigned char *plain, size_t *size)
{
    unsigned char frame[CAP], expected[64];

    size_t n = read_frame(session, frame, sizeof(frame));

    if (n < 105 || (n - 89) % 16 != 0)
        handleErrors("invalid encrypted frame");

    int type = frame[0];
    if (session->received == UINT64_MAX || get_number(frame + 1) != session->received)
        handleErrors("wrong sequence number");
    if (session->received == 0 ? type != AUTH : (type != DATA && type != CLOSE))
        handleErrors("unexpected message type");

    tag(session, session->rx, frame, n - 64, expected);
    if (CRYPTO_memcmp(expected, frame + n - 64, 64) != 0)
        handleErrors("HMAC verification failed");

    int count = decrypt(frame + 25, (int)n - 89, session->rx, frame + 9, plain);
    if (count > 2048 || (type == CLOSE && count != 0))
        handleErrors("invalid plaintext length");

    *size = (size_t)count;
    session->received++;

    return type;
}

void make_hello(const char *name, EVP_PKEY *identity, unsigned char *hello)
{
    if (!valid_name(name))
        handleErrors("invalid user name");

    memset(hello, 0, HELLO);
    hello[0] = 1;
    hello[1] = PROTOCOL_VERSION;
    memcpy(hello + 2, name, strlen(name));
    pubkey_put(identity, hello + 34);
    if (RAND_bytes(hello + 66, 32) != 1)
        handleErrors("random generator failed");
}

void receive_hello(Session *session, unsigned char *hello)
{
    size_t n = read_frame(session, hello, HELLO);
    if (n != HELLO || hello[0] != 1 || hello[1] != PROTOCOL_VERSION)
        handleErrors("invalid HELLO or protocol version (expected v3: ML-KEM-768)");

    memcpy(session->peer_name, hello + 2, 32);
    session->peer_name[32] = 0;
    if (!valid_name(session->peer_name))
        handleErrors("invalid peer name");

    for (size_t i = strlen(session->peer_name); i < 32; i++)
        if (hello[2 + i] != 0)
            handleErrors("invalid name padding");
}

void handshake(Session *session, EVP_PKEY *identity,
                const char *name, const char *known, int client)
{
    unsigned char local[HELLO], remote[HELLO];
    char path[512];

    puts("Exchanging identities and checking trust");
    make_hello(name, identity, local);
    if (client)
        send_frame(session, local, sizeof(local));

    receive_hello(session, remote);
    if (!client)
        send_frame(session, local, sizeof(local));

    if (strcmp(name, session->peer_name) == 0)
        handleErrors("invalid peer name");

    int path_len = snprintf(path, sizeof(path), "%s/%s.key", known, session->peer_name);
    if (path_len < 0 || path_len >= (int)sizeof(path))
        handleErrors("trust path too long");
    int save_key = trust_key(session, path, remote + 34);

    complete_handshake(session, identity, local, remote, client);

    if (save_key) {
        FILE *f = fopen(path, "wb");
        if (f == NULL)
            handleErrors("cannot save trusted key");
        if (fwrite(remote + 34, 1, 32, f) != 32)
            handleErrors("cannot save trusted key");
        if (fclose(f) != 0)
            handleErrors("cannot save trusted key");
    }

    printf("Connected to %s. Enter messages; /quit disconnects.\n", session->peer_name);
}

void complete_handshake(Session *session, EVP_PKEY *identity,
                        const unsigned char *local, const unsigned char *remote,
                        int client)
{
    unsigned char kem_public[1 + MLKEM_PUBLIC_LEN] = {KEM_PUBLIC};
    unsigned char kem_ciphertext[1 + MLKEM_CIPHERTEXT_LEN] = {KEM_CIPHERTEXT};
    unsigned char transcript[2 * HELLO + sizeof(kem_public) + sizeof(kem_ciphertext)];
    unsigned char secret[MLKEM_SECRET_LEN], derived[224];
    unsigned char auth[96], other_auth[CAP], signed_data[97];
    size_t n;

    puts("ML-KEM-768 key exchange and HKDF-SHA512");

    if (client) {
        n = read_frame(session, kem_public, sizeof(kem_public));
        if (n != sizeof(kem_public) || kem_public[0] != KEM_PUBLIC)
            handleErrors("invalid ML-KEM public key message");

        puts("ML-KEM-768: encapsulating shared secret");
        kem_encapsulate(kem_public + 1, kem_ciphertext + 1, secret);
        send_frame(session, kem_ciphertext, sizeof(kem_ciphertext));
    } else {
        puts("ML-KEM-768: generating temporary key pair");
        EVP_PKEY *kem_key = new_key("ML-KEM-768");
        kem_pubkey_put(kem_key, kem_public + 1);
        send_frame(session, kem_public, sizeof(kem_public));

        n = read_frame(session, kem_ciphertext, sizeof(kem_ciphertext));
        if (n != sizeof(kem_ciphertext) || kem_ciphertext[0] != KEM_CIPHERTEXT)
            handleErrors("invalid ML-KEM ciphertext message");

        puts("ML-KEM-768: decapsulating shared secret");
        kem_decapsulate(kem_key, kem_ciphertext + 1, secret);
        EVP_PKEY_free(kem_key);
    }

    memcpy(transcript, client ? local : remote, HELLO);
    memcpy(transcript + HELLO, client ? remote : local, HELLO);
    memcpy(transcript + 2 * HELLO, kem_public, sizeof(kem_public));
    memcpy(transcript + 2 * HELLO + sizeof(kem_public),
            kem_ciphertext, sizeof(kem_ciphertext));
    if (SHA512(transcript, sizeof(transcript), session->exchange_hash) == NULL)
        handleErrors("exchange hash");

    derive_keys(secret, sizeof(secret), session->exchange_hash, sizeof(session->exchange_hash),
                 derived, sizeof(derived));

    memcpy(session->tx, derived + (client ? 0 : 112), 112);
    memcpy(session->rx, derived + (client ? 112 : 0), 112);

    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(derived, sizeof(derived));

    puts("Confirming identities with encrypted Ed25519 signatures");

    if (RAND_bytes(auth, 32) != 1)
        handleErrors("random generator failed");

    memcpy(signed_data, session->exchange_hash, 64);
    signed_data[64] = client ? 1 : 2;
    memcpy(signed_data + 65, auth, 32);

    sign_message(identity, signed_data, sizeof(signed_data), auth + 32);

    if (client)
        send_record(session, AUTH, auth, sizeof(auth));

    if (read_record(session, other_auth, &n) != AUTH || n != 96)
        handleErrors("invalid authentication message");

    signed_data[64] = client ? 2 : 1;
    memcpy(signed_data + 65, other_auth, 32);

    EVP_PKEY *public_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, remote + 34, 32);
    if (public_key == NULL)
        handleErrors("peer Ed25519 public key");
    verify_message(public_key, signed_data, sizeof(signed_data), other_auth + 32, 64);
    EVP_PKEY_free(public_key);

    if (!client)
        send_record(session, AUTH, auth, sizeof(auth));

    memcpy(session->session_id, client ? auth : other_auth, 32);
    memcpy(session->session_id + 32, client ? other_auth : auth, 32);

}

void open_connection(Session *session, const char *ip, const char *port)
{
    char *end;
    long number = strtol(port, &end, 10);
    if (!*port || *end || number <= 0 || number > 65535)
        handleErrors("invalid port");

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)number);
    address.sin_addr.s_addr = htonl(INADDR_ANY);

    if (ip)
        if (inet_pton(AF_INET, ip, &address.sin_addr) != 1)
            handleErrors("invalid IPv4 address");

    session->connection = socket(AF_INET, SOCK_STREAM, 0);
    if (session->connection < 0)
        handleErrors("socket failed");

    if (ip) {
        printf("Connecting to %s:%s\n", ip, port);
        if (connect(session->connection, (struct sockaddr *)&address, sizeof(address)) != 0)
            handleErrors("connect failed");
    } else {
        int one = 1;
        if (setsockopt(session->connection, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0)
            handleErrors("setsockopt failed");

        if (bind(session->connection, (struct sockaddr *)&address, sizeof(address)) != 0)
            handleErrors("bind failed");
        if (listen(session->connection, 1) != 0)
            handleErrors("listen failed");

        printf("Waiting on port %s\n", port);

        int incoming = accept(session->connection, NULL, NULL);
        if (incoming < 0)
            handleErrors("accept failed");

        close(session->connection);
        session->connection = incoming;
    }

    struct timeval timeout = {120, 0};
    if (setsockopt(session->connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
        handleErrors("cannot set receive timeout");
    if (setsockopt(session->connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        handleErrors("cannot set send timeout");

    puts("TCP connection established");
}

void close_session(Session *session)
{
    if (session->connection >= 0)
        close(session->connection);
    OPENSSL_cleanse(session, sizeof(*session));
    session->connection = -1;
}
