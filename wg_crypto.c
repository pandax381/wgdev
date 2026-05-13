#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <openssl/evp.h>

#include "wg.h"
#include "util.h"

/*
 * ChaCha20-Poly1305 AEAD encryption
 *
 * nonce = counter (8 bytes LE) || 0x00000000 (4 bytes)
 * out = ciphertext || tag (16 bytes)
 *
 * Returns 0 on success, -1 on failure.
 */
int
wg_aead_encrypt(const uint8_t *key, uint64_t counter,
                const uint8_t *plaintext, size_t plaintext_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out)
{
    EVP_CIPHER_CTX *ctx;
    uint8_t nonce[WG_AEAD_NONCE_LEN];
    int len;

    /* Build nonce: zeros (4 bytes) || counter (8 bytes LE) */
    memset(nonce, 0, 4);
    memcpy(nonce + 4, &counter, 8);  /* Little-endian on LE host */

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new: failure\n");
        return -1;
    }
    if (!EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL)) {
        fprintf(stderr, "EVP_EncryptInit_ex: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if (!EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce)) {
        fprintf(stderr, "EVP_EncryptInit_ex (key/nonce): failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    /* AAD */
    if (aad && aad_len > 0) {
        if (!EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len)) {
            fprintf(stderr, "EVP_EncryptUpdate (AAD): failure\n");
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }
    /* Plaintext */
    if (!EVP_EncryptUpdate(ctx, out, &len, plaintext, (int)plaintext_len)) {
        fprintf(stderr, "EVP_EncryptUpdate: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    int ciphertext_len = len;
    if (!EVP_EncryptFinal_ex(ctx, out + len, &len)) {
        fprintf(stderr, "EVP_EncryptFinal_ex: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;
    /* Get tag and append */
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, WG_AEAD_TAG_LEN,
                              out + ciphertext_len)) {
        fprintf(stderr, "EVP_CIPHER_CTX_ctrl GET_TAG: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/*
 * ChaCha20-Poly1305 AEAD decryption
 *
 * ciphertext = encrypted data || tag (16 bytes)
 * ciphertext_len includes the 16-byte tag
 *
 * Returns 0 on success, -1 on failure.
 */
int
wg_aead_decrypt(const uint8_t *key, uint64_t counter,
                const uint8_t *ciphertext, size_t ciphertext_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out, size_t *out_len)
{
    EVP_CIPHER_CTX *ctx;
    uint8_t nonce[WG_AEAD_NONCE_LEN];
    int len;
    size_t enc_len;

    if (ciphertext_len < WG_AEAD_TAG_LEN) {
        fprintf(stderr, "ciphertext too short\n");
        return -1;
    }
    enc_len = ciphertext_len - WG_AEAD_TAG_LEN;

    /* Build nonce: zeros (4 bytes) || counter (8 bytes LE) */
    memset(nonce, 0, 4);
    memcpy(nonce + 4, &counter, 8);

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new: failure\n");
        return -1;
    }
    if (!EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL)) {
        fprintf(stderr, "EVP_DecryptInit_ex: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if (!EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce)) {
        fprintf(stderr, "EVP_DecryptInit_ex (key/nonce): failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    /* AAD */
    if (aad && aad_len > 0) {
        if (!EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len)) {
            fprintf(stderr, "EVP_DecryptUpdate (AAD): failure\n");
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }
    /* Ciphertext (without tag) */
    if (!EVP_DecryptUpdate(ctx, out, &len, ciphertext, (int)enc_len)) {
        fprintf(stderr, "EVP_DecryptUpdate: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    *out_len = (size_t)len;
    /* Set tag */
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, WG_AEAD_TAG_LEN,
                              (void *)(ciphertext + enc_len))) {
        fprintf(stderr, "EVP_CIPHER_CTX_ctrl SET_TAG: failure\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    /* Verify tag */
    if (!EVP_DecryptFinal_ex(ctx, out + *out_len, &len)) {
        fprintf(stderr, "AEAD decryption: tag verification failed\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    *out_len += (size_t)len;
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}
