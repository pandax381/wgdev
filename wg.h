#ifndef WG_H
#define WG_H

#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>

/*
 * Constants
 */
#define WG_KEY_LEN          32
#define WG_HASH_LEN         32
#define WG_AEAD_TAG_LEN     16
#define WG_AEAD_NONCE_LEN   12
#define WG_TIMESTAMP_LEN    12

/* Message types */
#define WG_MSG_INITIATION   1
#define WG_MSG_RESPONSE     2
#define WG_MSG_COOKIE       3
#define WG_MSG_TRANSPORT    4

/* Noise protocol strings */
#define WG_CONSTRUCTION     "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
#define WG_IDENTIFIER       "WireGuard v1 zx2c4 Jason@zx2c4.com"
#define WG_LABEL_MAC1       "mac1----"
#define WG_LABEL_COOKIE     "cookie--"

/*
 * Message structures
 */

/* Handshake Initiation (148 bytes) */
struct wg_msg_initiation {
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t sender_index;
    uint8_t  unencrypted_ephemeral[32];
    uint8_t  encrypted_static[32 + WG_AEAD_TAG_LEN];
    uint8_t  encrypted_timestamp[WG_TIMESTAMP_LEN + WG_AEAD_TAG_LEN];
    uint8_t  mac1[16];
    uint8_t  mac2[16];
} __attribute__((packed));

/* Handshake Response (92 bytes) */
struct wg_msg_response {
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t sender_index;
    uint32_t receiver_index;
    uint8_t  unencrypted_ephemeral[32];
    uint8_t  encrypted_nothing[0 + WG_AEAD_TAG_LEN];
    uint8_t  mac1[16];
    uint8_t  mac2[16];
} __attribute__((packed));

/* Transport Data (variable length) */
struct wg_msg_transport {
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t receiver_index;
    uint64_t counter;
    uint8_t  encrypted_data[];
} __attribute__((packed));

/*
 * Internal structures
 */

/* Noise handshake state */
struct wg_handshake {
    uint8_t hash[WG_HASH_LEN];
    uint8_t chaining_key[WG_HASH_LEN];
    uint8_t ephemeral_private[WG_KEY_LEN];
    uint8_t ephemeral_public[WG_KEY_LEN];
};

/* Transport keypair */
struct wg_keypair {
    uint8_t  send_key[WG_KEY_LEN];
    uint8_t  recv_key[WG_KEY_LEN];
    uint64_t send_counter;
    uint64_t recv_counter;
    uint32_t local_index;
    uint32_t remote_index;
};

/* Main context */
struct wg_context {
    int udp_fd;
    int tun_fd;
    uint8_t static_private[WG_KEY_LEN];
    uint8_t static_public[WG_KEY_LEN];
    uint8_t peer_static_public[WG_KEY_LEN];
    uint8_t psk[WG_KEY_LEN];
    struct wg_handshake hs;
    struct wg_keypair keypair;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
};

/*
 * wg_key.c - Cryptographic primitives
 */
extern int
wg_dh_generate(uint8_t *private_key, uint8_t *public_key);

extern int
wg_dh(const uint8_t *private_key, const uint8_t *public_key,
      uint8_t *shared_secret);

extern int
wg_blake2s(const uint8_t *data, size_t data_len,
           uint8_t *out, size_t out_len);

extern int
wg_blake2s_two(const uint8_t *a, size_t a_len,
               const uint8_t *b, size_t b_len,
               uint8_t *out, size_t out_len);

extern int
wg_hmac_blake2s(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *out, size_t out_len);

extern int
wg_mac(const uint8_t *key, size_t key_len,
       const uint8_t *data, size_t data_len,
       uint8_t *out);

extern int
wg_kdf1(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1);

extern int
wg_kdf2(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1, uint8_t *t2);

extern int
wg_kdf3(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1, uint8_t *t2, uint8_t *t3);

extern int
wg_tai64n(uint8_t *timestamp);

/*
 * wg_crypto.c - AEAD encryption/decryption
 */
extern int
wg_aead_encrypt(const uint8_t *key, uint64_t counter,
                const uint8_t *plaintext, size_t plaintext_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out);

extern int
wg_aead_decrypt(const uint8_t *key, uint64_t counter,
                const uint8_t *ciphertext, size_t ciphertext_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out, size_t *out_len);

/*
 * wg_tun.c - TUN device
 */
extern int
wg_tun_open(const char *dev_name);

extern ssize_t
wg_tun_read(int fd, uint8_t *buf, size_t size);

extern ssize_t
wg_tun_write(int fd, const uint8_t *buf, size_t size);

/*
 * wg.c - Noise protocol and transport
 */
extern int
wg_noise_init(struct wg_context *ctx);

extern int
wg_build_initiation(struct wg_context *ctx, struct wg_msg_initiation *msg);

extern int
wg_parse_response(struct wg_context *ctx, const struct wg_msg_response *msg);

extern int
wg_derive_transport_keys(struct wg_context *ctx);

extern int
wg_handshake(struct wg_context *ctx);

extern int
wg_encrypt_transport(struct wg_context *ctx,
                     const uint8_t *packet, size_t packet_len);

extern int
wg_decrypt_transport(struct wg_context *ctx,
                     const uint8_t *msg, size_t msg_len);

#endif
