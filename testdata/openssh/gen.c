/* Emits sntrup761 vectors from OpenSSH's sntrup761.c, with randombytes
 * drawn from an AES-256-CTR keystream (key = 32 bytes of the vector
 * index, zero IV), consumed continuously across calls. */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include "crypto_api.h"
volatile crypto_int16 crypto_int16_optblocker = 0;
volatile crypto_int32 crypto_int32_optblocker = 0;
volatile crypto_int64 crypto_int64_optblocker = 0;
static EVP_CIPHER_CTX *ctx;
void randombytes(void *buf, size_t len) {
	unsigned char z[4096]; int outl;
	memset(z, 0, len);
	EVP_EncryptUpdate(ctx, buf, &outl, z, (int)len);
}
static void hex(const char *name, const unsigned char *b, size_t n, int last) {
	printf("      \"%s\": \"", name);
	for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
	printf("\"%s\n", last ? "" : ",");
}
int main(void) {
	unsigned char key[32], iv[16] = {0}, pk[1158], sk[1763], ct[1039], k[32], k2[32], kr[32];
	int n = 8;
	printf("[\n");
	for (int i = 0; i < n; i++) {
		memset(key, i, sizeof key);
		ctx = EVP_CIPHER_CTX_new();
		EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv);
		crypto_kem_sntrup761_keypair(pk, sk);
		crypto_kem_sntrup761_enc(ct, k, pk);
		crypto_kem_sntrup761_dec(k2, ct, sk);
		if (memcmp(k, k2, 32)) return 1;
		ct[i * 129] ^= 1;
		crypto_kem_sntrup761_dec(kr, ct, sk);
		ct[i * 129] ^= 1;
		EVP_CIPHER_CTX_free(ctx);
		printf("  {\n      \"stream_key_byte\": %d,\n      \"tampered_byte\": %d,\n", i, i * 129);
		hex("pk", pk, sizeof pk, 0); hex("sk", sk, sizeof sk, 0);
		hex("ct", ct, sizeof ct, 0); hex("ss", k, sizeof k, 0);
		hex("ss_tampered", kr, sizeof kr, 1);
		printf("  }%s\n", i == n - 1 ? "" : ",");
	}
	printf("]\n");
	return 0;
}
