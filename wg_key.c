#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "wg.h"
#include "util.h"
#include <sys/time.h>

/*
 * Curve25519 DH key pair generation
 * Returns raw private key (32 bytes) and public key (32 bytes)
 */
int
wg_dh_generate(uint8_t *private_key, uint8_t *public_key)
{
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *pkey = NULL;
    size_t len;

    pctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL);
    if (!pctx) {
        fprintf(stderr, "EVP_PKEY_CTX_new_from_name: failure\n");
        return -1;
    }
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        fprintf(stderr, "EVP_PKEY_keygen_init: failure\n");
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        fprintf(stderr, "EVP_PKEY_keygen: failure\n");
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    EVP_PKEY_CTX_free(pctx);

    len = WG_KEY_LEN;
    if (EVP_PKEY_get_raw_private_key(pkey, private_key, &len) <= 0) {
        fprintf(stderr, "EVP_PKEY_get_raw_private_key: failure\n");
        EVP_PKEY_free(pkey);
        return -1;
    }
    len = WG_KEY_LEN;
    if (EVP_PKEY_get_raw_public_key(pkey, public_key, &len) <= 0) {
        fprintf(stderr, "EVP_PKEY_get_raw_public_key: failure\n");
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_PKEY_free(pkey);
    return 0;
}

/*
 * Curve25519 DH shared secret computation
 * private_key: 32-byte raw private key
 * public_key: 32-byte raw public key of peer
 * shared_secret: 32-byte output
 */
int
wg_dh(const uint8_t *private_key, const uint8_t *public_key,
      uint8_t *shared_secret)
{
    EVP_PKEY *priv_pkey, *pub_pkey;
    EVP_PKEY_CTX *pctx;
    size_t len = WG_KEY_LEN;

    priv_pkey = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL,
                                                 private_key, WG_KEY_LEN);
    if (!priv_pkey) {
        fprintf(stderr, "EVP_PKEY_new_raw_private_key_ex: failure\n");
        return -1;
    }
    pub_pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL,
                                               public_key, WG_KEY_LEN);
    if (!pub_pkey) {
        fprintf(stderr, "EVP_PKEY_new_raw_public_key_ex: failure\n");
        EVP_PKEY_free(priv_pkey);
        return -1;
    }

    pctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv_pkey, NULL);
    if (!pctx) {
        fprintf(stderr, "EVP_PKEY_CTX_new_from_pkey: failure\n");
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        return -1;
    }
    if (EVP_PKEY_derive_init(pctx) <= 0) {
        fprintf(stderr, "EVP_PKEY_derive_init: failure\n");
        EVP_PKEY_CTX_free(pctx);
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        return -1;
    }
    if (EVP_PKEY_derive_set_peer(pctx, pub_pkey) <= 0) {
        fprintf(stderr, "EVP_PKEY_derive_set_peer: failure\n");
        EVP_PKEY_CTX_free(pctx);
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        return -1;
    }
    if (EVP_PKEY_derive(pctx, shared_secret, &len) <= 0) {
        fprintf(stderr, "EVP_PKEY_derive: failure\n");
        EVP_PKEY_CTX_free(pctx);
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        return -1;
    }
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(priv_pkey);
    EVP_PKEY_free(pub_pkey);
    return 0;
}

/*
 * BLAKE2s-256 hash
 */
int
wg_blake2s(const uint8_t *data, size_t data_len,
           uint8_t *out, size_t out_len)
{
    EVP_MD *md;
    unsigned int md_len;

    (void)out_len;
    md = EVP_MD_fetch(NULL, "BLAKE2S256", NULL);
    if (!md) {
        fprintf(stderr, "EVP_MD_fetch BLAKE2S256: failure\n");
        return -1;
    }
    if (!EVP_Digest(data, data_len, out, &md_len, md, NULL)) {
        fprintf(stderr, "EVP_Digest BLAKE2S256: failure\n");
        EVP_MD_free(md);
        return -1;
    }
    EVP_MD_free(md);
    return 0;
}

/*
 * BLAKE2s hash of two concatenated inputs: HASH(a || b)
 */
int
wg_blake2s_two(const uint8_t *a, size_t a_len,
               const uint8_t *b, size_t b_len,
               uint8_t *out, size_t out_len)
{
    EVP_MD *md;
    EVP_MD_CTX *ctx;

    (void)out_len;
    md = EVP_MD_fetch(NULL, "BLAKE2S256", NULL);
    if (!md) {
        fprintf(stderr, "EVP_MD_fetch BLAKE2S256: failure\n");
        return -1;
    }
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_MD_free(md);
        return -1;
    }
    if (!EVP_DigestInit_ex(ctx, md, NULL)) {
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        return -1;
    }
    EVP_MD_free(md);
    if (!EVP_DigestUpdate(ctx, a, a_len)) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    if (!EVP_DigestUpdate(ctx, b, b_len)) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    unsigned int md_len;
    if (!EVP_DigestFinal_ex(ctx, out, &md_len)) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);
    return 0;
}

/*
 * HMAC-BLAKE2s
 * Used for KDF chains. Uses EVP_MAC "HMAC" with digest=BLAKE2S256.
 */
int
wg_hmac_blake2s(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *out, size_t out_len)
{
    EVP_MAC *mac;
    EVP_MAC_CTX *mctx;
    OSSL_PARAM params[2];
    size_t mac_len;

    mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) {
        fprintf(stderr, "EVP_MAC_fetch HMAC: failure\n");
        return -1;
    }
    mctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!mctx) {
        fprintf(stderr, "EVP_MAC_CTX_new: failure\n");
        return -1;
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                  "BLAKE2S256", 0);
    params[1] = OSSL_PARAM_construct_end();

    if (!EVP_MAC_init(mctx, key, key_len, params)) {
        fprintf(stderr, "EVP_MAC_init HMAC-BLAKE2s: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    if (!EVP_MAC_update(mctx, data, data_len)) {
        fprintf(stderr, "EVP_MAC_update: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    if (!EVP_MAC_final(mctx, out, &mac_len, out_len)) {
        fprintf(stderr, "EVP_MAC_final: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    EVP_MAC_CTX_free(mctx);
    return 0;
}

/*
 * Keyed-BLAKE2s MAC (16-byte output)
 * Used for mac1 computation. Uses EVP_MAC "BLAKE2SMAC".
 */
int
wg_mac(const uint8_t *key, size_t key_len,
       const uint8_t *data, size_t data_len,
       uint8_t *out)
{
    EVP_MAC *mac;
    EVP_MAC_CTX *mctx;
    OSSL_PARAM params[2];
    size_t mac_len;
    size_t size = 16;

    mac = EVP_MAC_fetch(NULL, "BLAKE2SMAC", NULL);
    if (!mac) {
        fprintf(stderr, "EVP_MAC_fetch BLAKE2SMAC: failure\n");
        return -1;
    }
    mctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!mctx) {
        fprintf(stderr, "EVP_MAC_CTX_new: failure\n");
        return -1;
    }

    params[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size);
    params[1] = OSSL_PARAM_construct_end();

    if (!EVP_MAC_init(mctx, key, key_len, params)) {
        fprintf(stderr, "EVP_MAC_init BLAKE2SMAC: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    if (!EVP_MAC_update(mctx, data, data_len)) {
        fprintf(stderr, "EVP_MAC_update: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    if (!EVP_MAC_final(mctx, out, &mac_len, 16)) {
        fprintf(stderr, "EVP_MAC_final: failure\n");
        EVP_MAC_CTX_free(mctx);
        return -1;
    }
    EVP_MAC_CTX_free(mctx);
    return 0;
}

/*
 * KDF1: returns 1 output
 * T0 = HMAC-BLAKE2s(key, input)
 * T1 = HMAC-BLAKE2s(T0, 0x01)
 */
int
wg_kdf1(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1)
{
    uint8_t t0[WG_HASH_LEN];
    uint8_t one = 0x01;

    if (wg_hmac_blake2s(key, WG_KEY_LEN, input, input_len,
                        t0, WG_HASH_LEN) == -1) {
        return -1;
    }
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, &one, 1,
                        t1, WG_HASH_LEN) == -1) {
        return -1;
    }
    return 0;
}

/*
 * KDF2: returns 2 outputs
 * T0 = HMAC-BLAKE2s(key, input)
 * T1 = HMAC-BLAKE2s(T0, 0x01)
 * T2 = HMAC-BLAKE2s(T0, T1 || 0x02)
 */
int
wg_kdf2(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1, uint8_t *t2)
{
    uint8_t t0[WG_HASH_LEN];
    uint8_t one = 0x01;
    uint8_t t1_two[WG_HASH_LEN + 1];

    if (wg_hmac_blake2s(key, WG_KEY_LEN, input, input_len,
                        t0, WG_HASH_LEN) == -1) {
        return -1;
    }
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, &one, 1,
                        t1, WG_HASH_LEN) == -1) {
        return -1;
    }
    memcpy(t1_two, t1, WG_HASH_LEN);
    t1_two[WG_HASH_LEN] = 0x02;
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, t1_two, WG_HASH_LEN + 1,
                        t2, WG_HASH_LEN) == -1) {
        return -1;
    }
    return 0;
}

/*
 * KDF3: returns 3 outputs
 * T0 = HMAC-BLAKE2s(key, input)
 * T1 = HMAC-BLAKE2s(T0, 0x01)
 * T2 = HMAC-BLAKE2s(T0, T1 || 0x02)
 * T3 = HMAC-BLAKE2s(T0, T2 || 0x03)
 */
int
wg_kdf3(const uint8_t *key, const uint8_t *input, size_t input_len,
        uint8_t *t1, uint8_t *t2, uint8_t *t3)
{
    uint8_t t0[WG_HASH_LEN];
    uint8_t one = 0x01;
    uint8_t tmp[WG_HASH_LEN + 1];

    if (wg_hmac_blake2s(key, WG_KEY_LEN, input, input_len,
                        t0, WG_HASH_LEN) == -1) {
        return -1;
    }
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, &one, 1,
                        t1, WG_HASH_LEN) == -1) {
        return -1;
    }
    memcpy(tmp, t1, WG_HASH_LEN);
    tmp[WG_HASH_LEN] = 0x02;
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, tmp, WG_HASH_LEN + 1,
                        t2, WG_HASH_LEN) == -1) {
        return -1;
    }
    memcpy(tmp, t2, WG_HASH_LEN);
    tmp[WG_HASH_LEN] = 0x03;
    if (wg_hmac_blake2s(t0, WG_HASH_LEN, tmp, WG_HASH_LEN + 1,
                        t3, WG_HASH_LEN) == -1) {
        return -1;
    }
    return 0;
}

/*
 * TAI64N timestamp
 * TAI64 = seconds since 1970-01-01 + 2^62 (big-endian uint64)
 * TAI64N = TAI64 + nanoseconds (big-endian uint32)
 * Total: 12 bytes
 */
int
wg_tai64n(uint8_t *timestamp)
{
    struct timespec ts;
    uint64_t tai64;
    uint32_t nano;

    if (clock_gettime(CLOCK_REALTIME, &ts) == -1) {
        perror("clock_gettime");
        return -1;
    }

    /* TAI64: seconds + 2^62 offset, big-endian */
    tai64 = (uint64_t)ts.tv_sec + 0x400000000000000aULL;
    timestamp[0] = (tai64 >> 56) & 0xff;
    timestamp[1] = (tai64 >> 48) & 0xff;
    timestamp[2] = (tai64 >> 40) & 0xff;
    timestamp[3] = (tai64 >> 32) & 0xff;
    timestamp[4] = (tai64 >> 24) & 0xff;
    timestamp[5] = (tai64 >> 16) & 0xff;
    timestamp[6] = (tai64 >>  8) & 0xff;
    timestamp[7] = (tai64 >>  0) & 0xff;

    /* Nanoseconds, big-endian */
    nano = (uint32_t)ts.tv_nsec;
    timestamp[8]  = (nano >> 24) & 0xff;
    timestamp[9]  = (nano >> 16) & 0xff;
    timestamp[10] = (nano >>  8) & 0xff;
    timestamp[11] = (nano >>  0) & 0xff;

    return 0;
}
