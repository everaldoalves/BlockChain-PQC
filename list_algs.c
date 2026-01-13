#include <stdio.h>
#include <oqs/oqs.h>

int main() {
    printf("=== SIGNATURE ALGORITHMS ===\n");
    for (size_t i = 0; i < OQS_SIG_alg_count(); i++) {
        printf("%s\n", OQS_SIG_alg_identifier(i));
    }

    printf("\n=== KEM ALGORITHMS ===\n");
    for (size_t i = 0; i < OQS_KEM_alg_count(); i++) {
        printf("%s\n", OQS_KEM_alg_identifier(i));
    }
    return 0;
}
