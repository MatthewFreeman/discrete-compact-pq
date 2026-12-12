/* Cross-version compatibility probe using synthetic identities. */
#include <oqs/oqs.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "Compatibility check failed at line %d\n", __LINE__); \
        exit(1); \
    } \
} while (0)

typedef struct {
    uint8_t public_key[OQS_SIG_ml_dsa_65_length_public_key];
    uint8_t secret_key[OQS_SIG_ml_dsa_65_length_secret_key];
    uint8_t signature[OQS_SIG_ml_dsa_65_length_signature];
    uint8_t kem_public_key[OQS_KEM_ml_kem_768_length_public_key];
    uint8_t kem_secret_key[OQS_KEM_ml_kem_768_length_secret_key];
    uint8_t ciphertext[OQS_KEM_ml_kem_768_length_ciphertext];
    uint8_t shared_secret[OQS_KEM_ml_kem_768_length_shared_secret];
} Record;

static uint32_t state;

static void fixture_random(uint8_t *output, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        output[i] = (uint8_t)state;
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    const int generate = strcmp(argv[1], "generate") == 0;
    CHECK(generate || strcmp(argv[1], "verify") == 0);
    FILE *file = fopen(argv[2], generate ? "wb" : "rb");
    CHECK(file != NULL);
    OQS_init();
    OQS_randombytes_custom_algorithm(fixture_random);

    for (unsigned i = 0; i < 64; ++i) {
        Record record = {0}, local = {0};
        uint8_t seed[64], message[37], shared[OQS_KEM_ml_kem_768_length_shared_secret];
        for (size_t j = 0; j < sizeof(seed); ++j) {
            seed[j] = (uint8_t)(i * 37 + j * 13);
        }
        for (size_t j = 0; j < sizeof(message); ++j) {
            message[j] = (uint8_t)(i + j * 7);
        }
        state = 0xabcdef01U + i;
        CHECK(OQS_SIG_ml_dsa_65_keypair_derand(local.public_key, local.secret_key, seed) == OQS_SUCCESS);
        CHECK(OQS_KEM_ml_kem_768_keypair_derand(local.kem_public_key, local.kem_secret_key, seed) == OQS_SUCCESS);

        if (generate) {
            record = local;
            size_t signature_length = sizeof(record.signature);
            CHECK(OQS_SIG_ml_dsa_65_sign(record.signature, &signature_length,
                  message, sizeof(message), record.secret_key) == OQS_SUCCESS);
            CHECK(signature_length == sizeof(record.signature));
            CHECK(OQS_KEM_ml_kem_768_encaps(record.ciphertext, record.shared_secret,
                  record.kem_public_key) == OQS_SUCCESS);
            CHECK(fwrite(&record, sizeof(record), 1, file) == 1);
        } else {
            CHECK(fread(&record, sizeof(record), 1, file) == 1);
            CHECK(memcmp(local.public_key, record.public_key, sizeof(record.public_key)) == 0);
            CHECK(memcmp(local.secret_key, record.secret_key, sizeof(record.secret_key)) == 0);
            CHECK(memcmp(local.kem_public_key, record.kem_public_key, sizeof(record.kem_public_key)) == 0);
            CHECK(memcmp(local.kem_secret_key, record.kem_secret_key, sizeof(record.kem_secret_key)) == 0);
        }

        CHECK(OQS_SIG_ml_dsa_65_verify(message, sizeof(message), record.signature,
              sizeof(record.signature), local.public_key) == OQS_SUCCESS);
        message[0] ^= 1;
        CHECK(OQS_SIG_ml_dsa_65_verify(message, sizeof(message), record.signature,
              sizeof(record.signature), local.public_key) != OQS_SUCCESS);
        message[0] ^= 1;
        record.signature[40] ^= 1;
        CHECK(OQS_SIG_ml_dsa_65_verify(message, sizeof(message), record.signature,
              sizeof(record.signature), local.public_key) != OQS_SUCCESS);
        CHECK(OQS_KEM_ml_kem_768_decaps(shared, record.ciphertext, local.kem_secret_key) == OQS_SUCCESS);
        CHECK(memcmp(shared, record.shared_secret, sizeof(shared)) == 0);
        record.ciphertext[40] ^= 1;
        CHECK(OQS_KEM_ml_kem_768_decaps(shared, record.ciphertext, local.kem_secret_key) == OQS_SUCCESS);
        CHECK(memcmp(shared, record.shared_secret, sizeof(shared)) != 0);
    }

    if (!generate) {
        CHECK(fgetc(file) == EOF && !ferror(file));
    }
    CHECK(fclose(file) == 0);
    OQS_destroy();
    puts("64 synthetic seed identities, signatures, encapsulations and rejection checks passed");
}
