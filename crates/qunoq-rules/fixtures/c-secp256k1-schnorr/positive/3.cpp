#include <secp256k1_musig.h>
    if (!secp256k1_musig_pubkey_agg(secp256k1_context_static, &agg, &cache, pubkeys.data(), pubkeys.size())) return {};
