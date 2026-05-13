#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include <openssl/rand.h>

#include "wg.h"
#include "util.h"

/*
 * Noise protocol initialization
 *
 * C_i = HASH(construction)
 * H_i = HASH(C_i || identifier)
 * H_i = HASH(H_i || peer_static_public)
 */
int
wg_noise_init(struct wg_context *ctx)
{
    const char *construction = WG_CONSTRUCTION;
    const char *identifier = WG_IDENTIFIER;

    /* C_i = HASH(construction) */
    if (wg_blake2s((const uint8_t *)construction, strlen(construction),
                   ctx->hs.chaining_key, WG_HASH_LEN) == -1) {
        return -1;
    }
    fprintf(stderr, "C_i (initial chaining key):\n");
    hexdump(stderr, ctx->hs.chaining_key, WG_HASH_LEN);

    /* H_i = HASH(C_i || identifier) */
    if (wg_blake2s_two(ctx->hs.chaining_key, WG_HASH_LEN,
                       (const uint8_t *)identifier, strlen(identifier),
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }
    fprintf(stderr, "H_i (after identifier):\n");
    hexdump(stderr, ctx->hs.hash, WG_HASH_LEN);

    /* H_i = HASH(H_i || peer_static_public) */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       ctx->peer_static_public, WG_KEY_LEN,
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }
    fprintf(stderr, "H_i (after peer static public):\n");
    hexdump(stderr, ctx->hs.hash, WG_HASH_LEN);

    return 0;
}

/*
 * Build Handshake Initiation message (148 bytes)
 *
 * 1. Generate ephemeral key pair
 * 2. msg.unencrypted_ephemeral = E_pub
 * 3. H = HASH(H || E_pub), C = KDF1(C, E_pub)        -- "e" token
 * 4. C, k = KDF2(C, DH(E_priv, S_pub_r))             -- es
 * 5. msg.encrypted_static = AEAD(k, 0, S_pub_i, H)
 * 6. H = HASH(H || msg.encrypted_static)
 * 7. C, k = KDF2(C, DH(S_priv_i, S_pub_r))          -- ss
 * 8. msg.encrypted_timestamp = AEAD(k, 0, TAI64N(), H)
 * 9. H = HASH(H || msg.encrypted_timestamp)
 * 10. msg.mac1 = MAC(HASH(label-mac1 || S_pub_r), msg[0..116])
 * 11. msg.mac2 = zeros
 */
int
wg_build_initiation(struct wg_context *ctx, struct wg_msg_initiation *msg)
{
    uint8_t dh_result[WG_KEY_LEN];
    uint8_t key[WG_KEY_LEN];
    uint8_t timestamp[WG_TIMESTAMP_LEN];
    uint8_t mac1_key[WG_HASH_LEN];

    memset(msg, 0, sizeof(*msg));
    msg->type = WG_MSG_INITIATION;

    /* Generate sender index */
    RAND_bytes((uint8_t *)&msg->sender_index, sizeof(msg->sender_index));
    ctx->keypair.local_index = msg->sender_index;
    fprintf(stderr, "sender_index: 0x%08x\n", msg->sender_index);

    /* Step 1: Generate ephemeral key pair */
    if (wg_dh_generate(ctx->hs.ephemeral_private,
                       ctx->hs.ephemeral_public) == -1) {
        return -1;
    }
    fprintf(stderr, "ephemeral public key:\n");
    hexdump(stderr, ctx->hs.ephemeral_public, WG_KEY_LEN);

    /* Step 2: msg.unencrypted_ephemeral = E_pub */
    memcpy(msg->unencrypted_ephemeral, ctx->hs.ephemeral_public, WG_KEY_LEN);

    /* Step 3: H = HASH(H || E_pub), C = KDF1(C, E_pub)  -- "e" token */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       ctx->hs.ephemeral_public, WG_KEY_LEN,
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }
    if (wg_kdf1(ctx->hs.chaining_key, ctx->hs.ephemeral_public, WG_KEY_LEN,
                ctx->hs.chaining_key) == -1) {
        return -1;
    }

    /* Step 4: C, k = KDF2(C, DH(E_priv, S_pub_r))  -- es */
    if (wg_dh(ctx->hs.ephemeral_private, ctx->peer_static_public,
              dh_result) == -1) {
        return -1;
    }
    fprintf(stderr, "DH(es) result:\n");
    hexdump(stderr, dh_result, WG_KEY_LEN);
    if (wg_kdf2(ctx->hs.chaining_key, dh_result, WG_KEY_LEN,
                ctx->hs.chaining_key, key) == -1) {
        return -1;
    }

    /* Step 5: msg.encrypted_static = AEAD(k, 0, S_pub_i, H) */
    if (wg_aead_encrypt(key, 0,
                        ctx->static_public, WG_KEY_LEN,
                        ctx->hs.hash, WG_HASH_LEN,
                        msg->encrypted_static) == -1) {
        return -1;
    }

    /* Step 6: H = HASH(H || msg.encrypted_static) */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       msg->encrypted_static, sizeof(msg->encrypted_static),
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }

    /* Step 7: C, k = KDF2(C, DH(S_priv_i, S_pub_r))  -- ss */
    if (wg_dh(ctx->static_private, ctx->peer_static_public,
              dh_result) == -1) {
        return -1;
    }
    fprintf(stderr, "DH(ss) result:\n");
    hexdump(stderr, dh_result, WG_KEY_LEN);
    if (wg_kdf2(ctx->hs.chaining_key, dh_result, WG_KEY_LEN,
                ctx->hs.chaining_key, key) == -1) {
        return -1;
    }

    /* Step 8: msg.encrypted_timestamp = AEAD(k, 0, TAI64N(), H) */
    if (wg_tai64n(timestamp) == -1) {
        return -1;
    }
    fprintf(stderr, "TAI64N timestamp:\n");
    hexdump(stderr, timestamp, WG_TIMESTAMP_LEN);
    if (wg_aead_encrypt(key, 0,
                        timestamp, WG_TIMESTAMP_LEN,
                        ctx->hs.hash, WG_HASH_LEN,
                        msg->encrypted_timestamp) == -1) {
        return -1;
    }

    /* Step 9: H = HASH(H || msg.encrypted_timestamp) */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       msg->encrypted_timestamp,
                       sizeof(msg->encrypted_timestamp),
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }

    /* Step 10: msg.mac1 = MAC(HASH(label-mac1 || S_pub_r), msg[0..116]) */
    /* mac1_key = HASH("mac1----" || peer_static_public) */
    if (wg_blake2s_two((const uint8_t *)WG_LABEL_MAC1, strlen(WG_LABEL_MAC1),
                       ctx->peer_static_public, WG_KEY_LEN,
                       mac1_key, WG_HASH_LEN) == -1) {
        return -1;
    }
    /* mac1 covers: type(1) + reserved(3) + sender_index(4) +
     * unencrypted_ephemeral(32) + encrypted_static(48) +
     * encrypted_timestamp(28) = 116 bytes */
    size_t mac1_input_len = offsetof(struct wg_msg_initiation, mac1);
    if (wg_mac(mac1_key, WG_HASH_LEN,
               (const uint8_t *)msg, mac1_input_len,
               msg->mac1) == -1) {
        return -1;
    }

    /* Step 11: mac2 = zeros (Cookie Reply not implemented) */
    memset(msg->mac2, 0, sizeof(msg->mac2));

    fprintf(stderr, "Handshake Initiation message (%zu bytes):\n",
            sizeof(*msg));
    hexdump(stderr, msg, sizeof(*msg));
    return 0;
}

/*
 * Parse Handshake Response message (92 bytes)
 *
 * 1. E_pub_r = msg.unencrypted_ephemeral
 * 2. H = HASH(H || E_pub_r), C = KDF1(C, E_pub_r)   -- "e" token
 * 3. C, k = KDF2(C, DH(E_priv_i, E_pub_r))          -- ee
 * 4. C, k = KDF2(C, DH(S_priv_i, E_pub_r))          -- se
 * 5. C, t, k = KDF3(C, psk)
 * 6. H = HASH(H || t)
 * 7. AEAD_DECRYPT(k, 0, msg.encrypted_nothing, H)
 * 8. H = HASH(H || msg.encrypted_nothing)
 */
int
wg_parse_response(struct wg_context *ctx, const struct wg_msg_response *msg)
{
    uint8_t dh_result[WG_KEY_LEN];
    uint8_t key[WG_KEY_LEN];
    uint8_t tau[WG_HASH_LEN];
    uint8_t mac1_key[WG_HASH_LEN];
    uint8_t expected_mac1[16];
    uint8_t dummy[1];
    size_t dummy_len;

    fprintf(stderr, "Parsing Handshake Response (%zu bytes)\n",
            sizeof(*msg));
    hexdump(stderr, msg, sizeof(*msg));

    /* Verify receiver_index matches our sender_index */
    if (msg->receiver_index != ctx->keypair.local_index) {
        fprintf(stderr, "receiver_index mismatch: expected 0x%08x, got 0x%08x\n",
                ctx->keypair.local_index, msg->receiver_index);
        return -1;
    }
    ctx->keypair.remote_index = msg->sender_index;
    fprintf(stderr, "remote sender_index: 0x%08x\n", msg->sender_index);

    /* Verify mac1: key = HASH(label-mac1 || destination's static public key)
     * Response is sent TO us (initiator), so use OUR static public key */
    if (wg_blake2s_two((const uint8_t *)WG_LABEL_MAC1, strlen(WG_LABEL_MAC1),
                       ctx->static_public, WG_KEY_LEN,
                       mac1_key, WG_HASH_LEN) == -1) {
        return -1;
    }
    size_t mac1_input_len = offsetof(struct wg_msg_response, mac1);
    if (wg_mac(mac1_key, WG_HASH_LEN,
               (const uint8_t *)msg, mac1_input_len,
               expected_mac1) == -1) {
        return -1;
    }
    if (memcmp(expected_mac1, msg->mac1, 16) != 0) {
        fprintf(stderr, "mac1 verification failed\n");
        return -1;
    }
    fprintf(stderr, "mac1 verified OK\n");

    /* Step 1: E_pub_r = msg.unencrypted_ephemeral */
    fprintf(stderr, "responder ephemeral public key:\n");
    hexdump(stderr, msg->unencrypted_ephemeral, WG_KEY_LEN);

    /* Step 2: H = HASH(H || E_pub_r), C = KDF1(C, E_pub_r)  -- "e" token */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       msg->unencrypted_ephemeral, WG_KEY_LEN,
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }
    if (wg_kdf1(ctx->hs.chaining_key, msg->unencrypted_ephemeral, WG_KEY_LEN,
                ctx->hs.chaining_key) == -1) {
        return -1;
    }

    /* Step 3: C, _ = KDF2(C, DH(E_priv_i, E_pub_r))  -- ee */
    if (wg_dh(ctx->hs.ephemeral_private, msg->unencrypted_ephemeral,
              dh_result) == -1) {
        return -1;
    }
    fprintf(stderr, "DH(ee) result:\n");
    hexdump(stderr, dh_result, WG_KEY_LEN);
    if (wg_kdf2(ctx->hs.chaining_key, dh_result, WG_KEY_LEN,
                ctx->hs.chaining_key, key) == -1) {
        return -1;
    }

    /* Step 4: C, _ = KDF2(C, DH(S_priv_i, E_pub_r))  -- se */
    if (wg_dh(ctx->static_private, msg->unencrypted_ephemeral,
              dh_result) == -1) {
        return -1;
    }
    fprintf(stderr, "DH(se) result:\n");
    hexdump(stderr, dh_result, WG_KEY_LEN);
    if (wg_kdf2(ctx->hs.chaining_key, dh_result, WG_KEY_LEN,
                ctx->hs.chaining_key, key) == -1) {
        return -1;
    }

    /* Step 5: C, tau, k = KDF3(C, psk) */
    if (wg_kdf3(ctx->hs.chaining_key, ctx->psk, WG_KEY_LEN,
                ctx->hs.chaining_key, tau, key) == -1) {
        return -1;
    }

    /* Step 6: H = HASH(H || tau) */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       tau, WG_HASH_LEN,
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }

    /* Step 7: AEAD_DECRYPT(k, 0, msg.encrypted_nothing, H) */
    dummy_len = 0;
    if (wg_aead_decrypt(key, 0,
                        msg->encrypted_nothing,
                        sizeof(msg->encrypted_nothing),
                        ctx->hs.hash, WG_HASH_LEN,
                        dummy, &dummy_len) == -1) {
        fprintf(stderr, "encrypted_nothing AEAD decryption failed\n");
        return -1;
    }
    fprintf(stderr, "encrypted_nothing AEAD verified OK\n");

    /* Step 8: H = HASH(H || msg.encrypted_nothing) */
    if (wg_blake2s_two(ctx->hs.hash, WG_HASH_LEN,
                       msg->encrypted_nothing,
                       sizeof(msg->encrypted_nothing),
                       ctx->hs.hash, WG_HASH_LEN) == -1) {
        return -1;
    }

    return 0;
}

/*
 * Derive transport keys from chaining key
 * T_send, T_recv = KDF2(C, "")
 * Initiator: send = T1, recv = T2
 */
int
wg_derive_transport_keys(struct wg_context *ctx)
{
    if (wg_kdf2(ctx->hs.chaining_key, (const uint8_t *)"", 0,
                ctx->keypair.send_key, ctx->keypair.recv_key) == -1) {
        return -1;
    }
    ctx->keypair.send_counter = 0;
    ctx->keypair.recv_counter = 0;

    fprintf(stderr, "transport send key:\n");
    hexdump(stderr, ctx->keypair.send_key, WG_KEY_LEN);
    fprintf(stderr, "transport recv key:\n");
    hexdump(stderr, ctx->keypair.recv_key, WG_KEY_LEN);
    return 0;
}

/*
 * Perform complete handshake
 * 1. Build and send Initiation
 * 2. Receive and parse Response
 * 3. Derive transport keys
 */
int
wg_handshake(struct wg_context *ctx)
{
    struct wg_msg_initiation init_msg;
    struct wg_msg_response resp_msg;
    ssize_t n;

    /* Initialize Noise state */
    if (wg_noise_init(ctx) == -1) {
        return -1;
    }

    /* Build Initiation message */
    fprintf(stderr, "=== Building Handshake Initiation ===\n");
    if (wg_build_initiation(ctx, &init_msg) == -1) {
        return -1;
    }

    /* Send Initiation */
    n = sendto(ctx->udp_fd, &init_msg, sizeof(init_msg), 0,
               (struct sockaddr *)&ctx->peer_addr, ctx->peer_addr_len);
    if (n != sizeof(init_msg)) {
        perror("sendto (initiation)");
        return -1;
    }
    fprintf(stderr, "Sent Handshake Initiation (%zd bytes)\n", n);

    /* Receive Response */
    uint8_t buf[256];
    struct sockaddr_storage from_addr;
    socklen_t from_len = sizeof(from_addr);
    n = recvfrom(ctx->udp_fd, buf, sizeof(buf), 0,
                 (struct sockaddr *)&from_addr, &from_len);
    if (n < 0) {
        perror("recvfrom (response)");
        return -1;
    }
    if (n < (ssize_t)sizeof(struct wg_msg_response) || buf[0] != WG_MSG_RESPONSE) {
        fprintf(stderr, "unexpected message: type=%d, len=%zd\n", buf[0], n);
        return -1;
    }
    memcpy(&resp_msg, buf, sizeof(resp_msg));

    /* Parse Response */
    fprintf(stderr, "=== Parsing Handshake Response ===\n");
    if (wg_parse_response(ctx, &resp_msg) == -1) {
        return -1;
    }

    /* Derive transport keys */
    fprintf(stderr, "=== Deriving Transport Keys ===\n");
    if (wg_derive_transport_keys(ctx) == -1) {
        return -1;
    }

    fprintf(stderr, "Handshake complete!\n");
    return 0;
}

/*
 * Encrypt IP packet and send as transport message
 */
int
wg_encrypt_transport(struct wg_context *ctx,
                     const uint8_t *packet, size_t packet_len)
{
    size_t msg_len = sizeof(struct wg_msg_transport) + packet_len + WG_AEAD_TAG_LEN;
    uint8_t buf[msg_len];
    struct wg_msg_transport *msg = (struct wg_msg_transport *)buf;
    ssize_t n;

    msg->type = WG_MSG_TRANSPORT;
    memset(msg->reserved, 0, sizeof(msg->reserved));
    msg->receiver_index = ctx->keypair.remote_index;
    msg->counter = ctx->keypair.send_counter;

    if (wg_aead_encrypt(ctx->keypair.send_key,
                        ctx->keypair.send_counter,
                        packet, packet_len,
                        NULL, 0,
                        msg->encrypted_data) == -1) {
        return -1;
    }
    ctx->keypair.send_counter++;

    n = sendto(ctx->udp_fd, buf, msg_len, 0,
               (struct sockaddr *)&ctx->peer_addr, ctx->peer_addr_len);
    if (n < 0) {
        perror("sendto (transport)");
        return -1;
    }
    return 0;
}

/*
 * Decrypt received transport message and write to TUN
 */
int
wg_decrypt_transport(struct wg_context *ctx,
                     const uint8_t *data, size_t data_len)
{
    const struct wg_msg_transport *msg = (const struct wg_msg_transport *)data;
    size_t hdr_len = sizeof(struct wg_msg_transport);
    size_t encrypted_len;
    uint8_t packet[data_len];
    size_t packet_len;

    if (data_len < hdr_len + WG_AEAD_TAG_LEN) {
        fprintf(stderr, "transport message too short\n");
        return -1;
    }
    encrypted_len = data_len - hdr_len;

    if (wg_aead_decrypt(ctx->keypair.recv_key,
                        msg->counter,
                        msg->encrypted_data, encrypted_len,
                        NULL, 0,
                        packet, &packet_len) == -1) {
        return -1;
    }

    /* Write decrypted IP packet to TUN */
    if (packet_len > 0) {
        wg_tun_write(ctx->tun_fd, packet, packet_len);
    }
    return 0;
}
