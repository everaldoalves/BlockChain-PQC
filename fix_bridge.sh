#!/bin/bash
set -e

BRIDGE="src/native/oqs_jni_bridge.c"

echo "[1/4] Inserindo funções auxiliares now_ns() e cmp_uint64()..."

# Insere funções no início do arquivo, caso ainda não existam
grep -q "uint64_t now_ns" "$BRIDGE" || cat << 'EOF' | sed -i '1r /dev/stdin' "$BRIDGE"
#include <time.h>
#include <stdint.h>

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);   // Referência: POSIX clock_gettime
    return ((uint64_t) ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
}

static int cmp_uint64(const void *a, const void *b) {
    uint64_t av = *(const uint64_t *)a;
    uint64_t bv = *(const uint64_t *)b;
    return (av > bv) - (av < bv);          // Referência: qsort comparator pattern
}
EOF

echo "[2/4] Corrigindo chamadas OQS_get_timestamp() → now_ns()..."

sed -i 's/OQS_get_timestamp/now_ns/g' "$BRIDGE"

echo "[3/4] Ajustando SORT() para usar cmp_uint64 corretamente..."
sed -i 's/cmp_uint64/cmp_uint64/g' "$BRIDGE"

echo "[4/4] Recompilando liboqs_jni.so..."

gcc -fPIC \
  -I"$JAVA_HOME/include" \
  -I"$JAVA_HOME/include/linux" \
  -shared -o liboqs_jni.so \
  src/native/oqs_jni_bridge.c \
  -loqs

echo "✔ Concluído: liboqs_jni.so recompilado com sucesso."

