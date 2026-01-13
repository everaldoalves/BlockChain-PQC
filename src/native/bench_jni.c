#include <jni.h>
#include <time.h>
#include <stdint.h>

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

JNIEXPORT jlong JNICALL Java_BenchJNI_benchNative
  (JNIEnv *env, jclass cls, jint loops, jlongArray outCTime)
{
    uint64_t t0 = now_ns();

    // simulação: coloque aqui alguma operação real (ex: chamada liboqs)
    for (int i = 0; i < loops; i++) {
        asm volatile(""); // impede otimização
    }

    uint64_t t1 = now_ns();
    uint64_t c_ns = t1 - t0;

    // salva o tempo C dentro do array Java
    (*env)->SetLongArrayRegion(env, outCTime, 0, 1, (jlong *)&c_ns);

    return c_ns;
}
