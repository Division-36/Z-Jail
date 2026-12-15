#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/util.h"

static int n_pass, n_fail;
static void check(const char *name, int cond){
	if(cond){ n_pass++; printf("  %-44s PASS\n", name); }
	else { n_fail++; printf("  %-44s FAIL\n", name); }
}

int main(void){
	static const uint8_t sample[] = { 0x00, 0xff, 0xab, 0x10, 0x5a };
	uint8_t out[8];
	char hex[600];
	size_t i;
	int ok;

	printf("=== Util Unit Test ===\n");

	axiom_hex_encode(sample, sizeof(sample), hex);
	check("hex encode known bytes", strcmp(hex, "00ffab105a") == 0);

	ok = (axiom_hex_decode("00ffab105a", out, sizeof(sample)) == 0)
		&& memcmp(out, sample, sizeof(sample)) == 0;
	check("hex decode lowercase roundtrip", ok);

	ok = (axiom_hex_decode("00FFAB105A", out, sizeof(sample)) == 0)
		&& memcmp(out, sample, sizeof(sample)) == 0;
	check("hex decode uppercase", ok);

	check("hex decode invalid char rejected", axiom_hex_decode("00fg", out, 2) == -1);
	check("hex decode short input rejected", axiom_hex_decode("0", out, 1) == -1);
	check("hex decode empty input rejected", axiom_hex_decode("", out, 1) == -1);

	{
		static uint8_t all[256], back[256];
		char big[513];
		for(i = 0; i < 256; i++) all[i] = (uint8_t)i;
		axiom_hex_encode(all, 256, big);
		ok = strlen(big) == 512
			&& axiom_hex_decode(big, back, 256) == 0
			&& memcmp(all, back, 256) == 0;
		check("hex roundtrip all 256 byte values", ok);
	}

	{
		axiom_blake2b_ctx ctx;
		uint8_t d1[32], d2[32];
		const char *msg = "abc";
		axiom_blake2b_init(&ctx);
		axiom_blake2b_update(&ctx, msg, 3);
		axiom_blake2b_final(&ctx, d1);
		axiom_blake2b_init(&ctx);
		for(i = 0; i < 3; i++) axiom_blake2b_update(&ctx, msg + i, 1);
		axiom_blake2b_final(&ctx, d2);
		check("blake2b stream == one-shot", memcmp(d1, d2, 32) == 0);
		axiom_hex_encode(d1, 32, hex);
		check("blake2b(\"abc\") known vector",
			strcmp(hex, "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319") == 0);
	}

	{
		long long t0 = axiom_epoch_ns(), t1 = axiom_epoch_ns();
		check("epoch_ns positive and non-decreasing", t0 > 0 && t1 >= t0);
	}

	printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
	return n_fail > 0 ? 1 : 0;
}
