/* RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
 * Same test as pqclean_ek_check.c, liboqs side (ML-KEM-768 through OQS_KEM_encaps). */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <oqs/oqs.h>

static void set_coeff0(uint8_t *ek, unsigned v) {
  unsigned c1 = (ek[1] >> 4) | ((unsigned)ek[2] << 4);
  ek[0] = v & 0xff;
  ek[1] = (uint8_t)((v >> 8) | ((c1 & 0xf) << 4));
  ek[2] = (uint8_t)(c1 >> 4);
}
int main(void) {
  OQS_KEM *k = OQS_KEM_new("ML-KEM-768");
  if (!k) { puts("ML-KEM-768 not enabled"); return 2; }
  uint8_t *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key);
  uint8_t *ct = malloc(k->length_ciphertext), *ss = malloc(k->length_shared_secret);
  unsigned cases[] = {-1u, 3328, 3329, 4095};
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
    if (OQS_KEM_keypair(k, pk, sk) != OQS_SUCCESS) { puts("keypair failed"); return 2; }
    if (cases[i] != -1u) set_coeff0(pk, cases[i]);
    int r = OQS_KEM_encaps(k, ct, ss, pk);
    if (cases[i] == -1u) printf("liboqs   coeff0=unmodified enc_return=%d\n", r);
    else printf("liboqs   coeff0=%u enc_return=%d\n", cases[i], r);
  }
  OQS_KEM_free(k);
  return 0;
}
