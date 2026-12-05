#ifndef LAB04_PROTOCOL_H
#define LAB04_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define CAP 4096
#define HELLO 98
#define PROTOCOL_VERSION 3
#define AUTH 3
#define DATA 4
#define CLOSE 5
#define KEM_PUBLIC 6
#define KEM_CIPHERTEXT 7
#define MLKEM_PUBLIC_LEN 1184
#define MLKEM_CIPHERTEXT_LEN 1088
#define MLKEM_SECRET_LEN 32

typedef struct {
    int connection;
    unsigned char tx[112], rx[112];
    unsigned char exchange_hash[64], session_id[64];
    uint64_t sent, received;
    char peer_name[33];
} Session;

void handleErrors(const char *info);
int valid_name(const char *name);
void fingerprint(const char *label, const unsigned char *key);
int trust_key(Session *session, const char *path, const unsigned char *key);
void generate(const char *private_file, const char *public_file, char *password);
EVP_PKEY *load_keys(const char *private_file, const char *public_file, char *password);
void open_connection(Session *session, const char *ip, const char *port);
void close_session(Session *session);
void send_frame(Session *session, unsigned char *data, size_t n);
size_t read_frame(Session *session, unsigned char *data, size_t capacity);
void send_record(Session *session, int type, const unsigned char *plain, size_t n);
int read_record(Session *session, unsigned char *plain, size_t *size);
void make_hello(const char *name, EVP_PKEY *identity, unsigned char *hello);
void receive_hello(Session *session, unsigned char *hello);
void complete_handshake(Session *session, EVP_PKEY *identity,
                        const unsigned char *local, const unsigned char *remote,
                        int client);
void handshake(Session *session, EVP_PKEY *identity,
                const char *name, const char *known, int client);

#endif
