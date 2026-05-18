/**
 * SHA-256 Header for Contiki OS / Cooja simulation
 * Used by the IBA authentication scheme
 */

#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <stddef.h>

/* SHA-256 Context Structure */
typedef struct
{
    uint8_t data[64];  /* Current 512-bit chunk of message */
    uint32_t datalen;  /* Length of data in current chunk */
    uint64_t bitlen;   /* Total message length in bits */
    uint32_t state[8]; /* Hash state */
} sha256_ctx;

/* Initialize SHA-256 context */
void sha256_init(sha256_ctx *ctx);

/* Update SHA-256 context with input data */
void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len);

/* Finalize SHA-256 operation and output the hash */
void sha256_final(sha256_ctx *ctx, uint8_t *hash);

/* Combined function for convenience */
void sha256(const uint8_t *data, size_t len, uint8_t *hash);

#endif /* SHA256_H */