#include "OqsTest.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>



JNIEXPORT jstring JNICALL Java_OqsTest_getLibOqsVersion
  (JNIEnv *env, jobject thisObj) {

    const char *version = OQS_version();
    return (*env)->NewStringUTF(env, version);
}



JNIEXPORT jstring JNICALL Java_OqsTest_generateKemKeyPair
  (JNIEnv *env, jobject obj) {

    // Novo formato da liboqs
    OQS_KEM *kem = OQS_KEM_new("FrodoKEM-640-AES");
    if (kem == NULL) {
        return (*env)->NewStringUTF(env, "Erro: KEM FrodoKEM-640-AES não disponível");
    }

    uint8_t *public_key = malloc(kem->length_public_key);
    uint8_t *secret_key = malloc(kem->length_secret_key);

    if (public_key == NULL || secret_key == NULL) {
        return (*env)->NewStringUTF(env, "Erro: malloc falhou");
    }

    OQS_STATUS rc = OQS_KEM_keypair(kem, public_key, secret_key);

    if (rc != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        free(public_key);
        free(secret_key);
        return (*env)->NewStringUTF(env, "Erro durante geração do par de chaves");
    }

    // Monta resposta
    char buffer[4096];
    snprintf(buffer, sizeof(buffer),
             "Public key size: %zu bytes\nSecret key size: %zu bytes\n",
             kem->length_public_key, kem->length_secret_key);

    OQS_KEM_free(kem);
    free(public_key);
    free(secret_key);

    return (*env)->NewStringUTF(env, buffer);
}

