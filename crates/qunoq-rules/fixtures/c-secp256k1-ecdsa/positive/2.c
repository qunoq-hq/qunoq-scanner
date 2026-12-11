#include "secp256k1/include/secp256k1.h"
int check(const secp256k1_context *ctx, const secp256k1_ecdsa_signature *sig, const unsigned char *msg, const secp256k1_pubkey *pk) {
    return secp256k1_ecdsa_verify(ctx, sig, msg, pk);
}
