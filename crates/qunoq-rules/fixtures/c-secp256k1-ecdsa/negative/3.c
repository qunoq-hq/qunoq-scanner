/* Same function name, but no libsecp256k1 header: someone else's API. */
#include "mysig.h"
int r = secp256k1_ecdsa_sign(ctx, &sig, msg, key, NULL, NULL);
