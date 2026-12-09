/* A NaCl-style API in a PQC library: same name, different algorithm. */
#include "kem.h"
int crypto_box_keypair(unsigned char *pk, unsigned char *sk) { return pqc_kem_keypair(pk, sk); }
