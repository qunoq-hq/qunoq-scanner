// Bitcoin Core src/key.cpp style: signing with libsecp256k1.
#include <secp256k1.h>
bool CKey::Sign(const uint256& hash, std::vector<unsigned char>& vchSig) const {
    secp256k1_ecdsa_signature sig;
    int ret = secp256k1_ecdsa_sign(secp256k1_context_sign, &sig, hash.begin(), UCharCast(begin()), secp256k1_nonce_function_rfc6979, nullptr);
    return ret;
}
