#include <secp256k1_ellswift.h>
    bool success = secp256k1_ellswift_xdh(secp256k1_context_static, UCharCast(output.data()), UCharCast(their_ellswift.data()), UCharCast(our_ellswift.data()), UCharCast(begin()), initiating ? 0 : 1, secp256k1_ellswift_xdh_hash_function_bip324, nullptr);
