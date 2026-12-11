#include <secp256k1_ecdh.h>
if (!secp256k1_ecdh(ctx, shared_secret, &pubkey, seckey, NULL, NULL)) return 1;
