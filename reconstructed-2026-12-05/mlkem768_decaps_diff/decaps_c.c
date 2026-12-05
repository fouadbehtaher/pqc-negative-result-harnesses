/* RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
 * Reads vectors.txt (seed dk ct ref) and prints "<impl> <shared secret>" for each line.
 * Build with -DIMPL_PQCLEAN (PQClean ML-KEM-768 clean) or -DIMPL_LIBOQS (liboqs ML-KEM-768).
 * Secret key format is the FIPS 203 dk, identical in both. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef IMPL_PQCLEAN
#include "api.h"
#elif defined(IMPL_LIBOQS)
#include <oqs/oqs.h>
#endif
static int hex2bin(const char *h, uint8_t *o, size_t n) {
  for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
  return 0;
}
int main(int argc, char **argv) {
  FILE *f = fopen(argc > 1 ? argv[1] : "vectors.txt", "r");
  if (!f) return 2;
  static char line[16384]; static char seedh[200], dkh[8000], cth[4000], refh[200];
  uint8_t dk[2400], ct[1088], ss[32];
#ifdef IMPL_LIBOQS
  OQS_KEM *k = OQS_KEM_new("ML-KEM-768"); if (!k) return 2;
#endif
  while (fgets(line, sizeof line, f)) {
    if (sscanf(line, "%199s %7999s %3999s %199s", seedh, dkh, cth, refh) != 4) continue;
    hex2bin(dkh, dk, 2400); hex2bin(cth, ct, 1088);
#ifdef IMPL_PQCLEAN
    int r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, dk);
#else
    int r = OQS_KEM_decaps(k, ss, ct, dk) == OQS_SUCCESS ? 0 : -1;
#endif
    if (r != 0) { puts("ERROR"); continue; }
    for (int i = 0; i < 32; i++) printf("%02x", ss[i]);
    putchar('\n');
  }
  return 0;
}
