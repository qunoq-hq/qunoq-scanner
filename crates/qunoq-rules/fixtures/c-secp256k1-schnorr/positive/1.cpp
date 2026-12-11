#include <secp256k1_schnorrsig.h>
bool CKey::SignSchnorr(const uint256& hash, std::span<unsigned char> sig) const {
    return secp256k1_schnorrsig_sign32(secp256k1_context_sign, sig.data(), hash.data(), &keypair, aux.data());
}
