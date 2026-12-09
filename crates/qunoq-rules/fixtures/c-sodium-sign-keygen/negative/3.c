/* NIST PQC reference API (e.g. ML-DSA, FAEST in liboqs): same function name, no libsodium. */
#include "api.h"
int crypto_sign_keypair(uint8_t *pk, uint8_t *sk) {
    return faest_keygen(pk, sk);
}
