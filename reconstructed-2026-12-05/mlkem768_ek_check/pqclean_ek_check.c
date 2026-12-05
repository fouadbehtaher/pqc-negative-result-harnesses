/* RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
 * ML-KEM-768 encapsulation-key modulus check, PQClean side.
 * Generates a valid key, overwrites polynomial coefficient 0 of the encapsulation key with a chosen
 * 12-bit value, then calls encapsulate. FIPS 203 section 7.2 requires the key to be rejected when any
 * coefficient is >= q (3329). Prints the return code of crypto_kem_enc for each case. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#define PK PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SK PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES
#define CT PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define SS PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES

static void set_coeff0(uint8_t *ek, unsigned v) {
  unsigned c1 = (ek[1] >> 4) | ((unsigned)ek[2] << 4);
  ek[0] = v & 0xff;
  ek[1] = (uint8_t)((v >> 8) | ((c1 & 0xf) << 4));
  ek[2] = (uint8_t)(c1 >> 4);
}
int main(void) {
  static uint8_t pk[PK], sk[SK], ct[CT], ss[SS];
  unsigned cases[] = {-1u, 3328, 3329, 4095};   /* -1 = unmodified control */
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk) != 0) { puts("keypair failed"); return 2; }
    if (cases[i] != -1u) set_coeff0(pk, cases[i]);
    int r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk);
    if (cases[i] == -1u) printf("pqclean  coeff0=unmodified enc_return=%d\n", r);
    else printf("pqclean  coeff0=%u enc_return=%d\n", cases[i], r);
  }
  return 0;
}
