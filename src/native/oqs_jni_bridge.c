// oqs_jni_bridge.c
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
#include <jni.h>
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

// Header gerado por: javac -h src/main/java org/oqs/OqsBridge.java
#include "org_oqs_OqsBridge.h"

/* ============================================================
 * Helpers
 * ============================================================ */
static jbyteArray to_jbytearray(JNIEnv *env, const uint8_t *buf, size_t len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte*)buf);
    return arr;
}

static jobjectArray make_pair_bytearrays(JNIEnv *env,
                                         const uint8_t *a, size_t a_len,
                                         const uint8_t *b, size_t b_len) {
    jclass byteArrClass = (*env)->FindClass(env, "[B");
    if (byteArrClass == NULL) return NULL;

    jobjectArray pair = (*env)->NewObjectArray(env, 2, byteArrClass, NULL);
    jbyteArray ja = to_jbytearray(env, a, a_len);
    jbyteArray jb = to_jbytearray(env, b, b_len);

    (*env)->SetObjectArrayElement(env, pair, 0, ja);
    (*env)->SetObjectArrayElement(env, pair, 1, jb);
    return pair;
}

/* ============================================================
 * KEM: new / free
 * ============================================================ */
JNIEXPORT jlong JNICALL Java_org_oqs_OqsBridge_kem_1new
  (JNIEnv *env, jobject obj, jstring jname) {

    const char *name = (*env)->GetStringUTFChars(env, jname, NULL);
    if (name == NULL) return 0;

    OQS_KEM *kem = OQS_KEM_new(name);

    (*env)->ReleaseStringUTFChars(env, jname, name);
    return (jlong)(intptr_t)kem;
}

JNIEXPORT void JNICALL Java_org_oqs_OqsBridge_kem_1free
  (JNIEnv *env, jobject obj, jlong handle) {

    OQS_KEM *kem = (OQS_KEM*)(intptr_t)handle;
    if (kem != NULL) OQS_KEM_free(kem);
}

/* ============================================================
 * KEM: keypair
 * ============================================================ */
JNIEXPORT jobjectArray JNICALL Java_org_oqs_OqsBridge_kem_1keypair
  (JNIEnv *env, jobject obj, jlong handle) {

    OQS_KEM *kem = (OQS_KEM*)(intptr_t)handle;
    if (kem == NULL) return NULL;

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    if (!pk || !sk) { free(pk); free(sk); return NULL; }

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        free(pk); free(sk); return NULL;
    }

    jobjectArray pair =
        make_pair_bytearrays(env, pk, kem->length_public_key, sk, kem->length_secret_key);

    memset(pk, 0, kem->length_public_key); free(pk);
    memset(sk, 0, kem->length_secret_key); free(sk);

    return pair;
}

/* ============================================================
 * KEM: encaps
 * ============================================================ */
JNIEXPORT jobjectArray JNICALL Java_org_oqs_OqsBridge_kem_1encaps
  (JNIEnv *env, jobject obj, jlong handle, jbyteArray jpk) {

    OQS_KEM *kem = (OQS_KEM*)(intptr_t)handle;
    if (kem == NULL) return NULL;

    jsize pk_len = (*env)->GetArrayLength(env, jpk);
    uint8_t *pk = malloc(pk_len);
    (*env)->GetByteArrayRegion(env, jpk, 0, pk_len, (jbyte*)pk);

    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss = malloc(kem->length_shared_secret);

    if (!ct || !ss) { free(pk); free(ct); free(ss); return NULL; }

    if (OQS_KEM_encaps(kem, ct, ss, pk) != OQS_SUCCESS) {
        free(pk); free(ct); free(ss); return NULL;
    }

    jobjectArray ret =
        make_pair_bytearrays(env, ct, kem->length_ciphertext, ss, kem->length_shared_secret);

    memset(pk, 0, pk_len); free(pk);
    memset(ct, 0, kem->length_ciphertext); free(ct);
    memset(ss, 0, kem->length_shared_secret); free(ss);

    return ret;
}

/* ============================================================
 * KEM: decaps
 * ============================================================ */
JNIEXPORT jbyteArray JNICALL Java_org_oqs_OqsBridge_kem_1decaps
  (JNIEnv *env, jobject obj, jlong handle, jbyteArray jct, jbyteArray jsk) {

    OQS_KEM *kem = (OQS_KEM*)(intptr_t)handle;
    if (kem == NULL) return NULL;

    jsize ct_len = (*env)->GetArrayLength(env, jct);
    jsize sk_len = (*env)->GetArrayLength(env, jsk);

    uint8_t *ct = malloc(ct_len);
    uint8_t *sk = malloc(sk_len);

    (*env)->GetByteArrayRegion(env, jct, 0, ct_len, (jbyte*)ct);
    (*env)->GetByteArrayRegion(env, jsk, 0, sk_len, (jbyte*)sk);

    uint8_t *ss = malloc(kem->length_shared_secret);

    if (!ct || !sk || !ss) { free(ct); free(sk); free(ss); return NULL; }

    if (OQS_KEM_decaps(kem, ss, ct, sk) != OQS_SUCCESS) {
        free(ct); free(sk); free(ss); return NULL;
    }

    jbyteArray jss = to_jbytearray(env, ss, kem->length_shared_secret);

    memset(ct,0,ct_len); memset(sk,0,sk_len); memset(ss,0,kem->length_shared_secret);
    free(ct); free(sk); free(ss);

    return jss;
}

/* ============================================================
 * SIG: new / free
 * ============================================================ */
JNIEXPORT jlong JNICALL Java_org_oqs_OqsBridge_sig_1new
  (JNIEnv *env, jobject obj, jstring jname) {

    const char *name = (*env)->GetStringUTFChars(env, jname, NULL);
    if (name == NULL) return 0;

    OQS_SIG *sig = OQS_SIG_new(name);

    (*env)->ReleaseStringUTFChars(env, jname, name);
    return (jlong)(intptr_t)sig;
}

JNIEXPORT void JNICALL Java_org_oqs_OqsBridge_sig_1free
  (JNIEnv *env, jobject obj, jlong handle) {

    OQS_SIG *sig = (OQS_SIG*)(intptr_t)handle;
    if (sig != NULL) OQS_SIG_free(sig);
}

/* ============================================================
 * SIG: keypair
 * ============================================================ */
JNIEXPORT jobjectArray JNICALL Java_org_oqs_OqsBridge_sig_1keypair
  (JNIEnv *env, jobject obj, jlong handle) {

    OQS_SIG *sig = (OQS_SIG*)(intptr_t)handle;
    if (sig == NULL) return NULL;

    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);

    if (!pk || !sk) { free(pk); free(sk); return NULL; }

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        free(pk); free(sk); return NULL;
    }

    jobjectArray pair =
        make_pair_bytearrays(env, pk, sig->length_public_key, sk, sig->length_secret_key);

    memset(pk,0,sig->length_public_key); free(pk);
    memset(sk,0,sig->length_secret_key); free(sk);

    return pair;
}

/* ============================================================
 * SIG: sign
 * ============================================================ */
JNIEXPORT jbyteArray JNICALL Java_org_oqs_OqsBridge_sig_1sign
  (JNIEnv *env, jobject obj, jlong handle, jbyteArray jsk, jbyteArray jmsg) {

    OQS_SIG *sig = (OQS_SIG*)(intptr_t)handle;
    if (sig == NULL) return NULL;

    jsize sk_len = (*env)->GetArrayLength(env, jsk);
    jsize msg_len = (*env)->GetArrayLength(env, jmsg);

    uint8_t *sk = malloc(sk_len);
    uint8_t *msg = malloc(msg_len);

    if (!sk || !msg) { free(sk); free(msg); return NULL; }

    (*env)->GetByteArrayRegion(env, jsk, 0, sk_len, (jbyte*)sk);
    (*env)->GetByteArrayRegion(env, jmsg, 0, msg_len, (jbyte*)msg);

    uint8_t *sigbuf = malloc(sig->length_signature);
    size_t siglen = 0;

    if (OQS_SIG_sign(sig, sigbuf, &siglen, msg, msg_len, sk) != OQS_SUCCESS) {
        free(sk); free(msg); free(sigbuf); return NULL;
    }

    jbyteArray jsig = to_jbytearray(env, sigbuf, siglen);

    memset(sk,0,sk_len); memset(msg,0,msg_len); memset(sigbuf,0,siglen);
    free(sk); free(msg); free(sigbuf);

    return jsig;
}

/* ============================================================
 * SIG: verify
 * ============================================================ */
JNIEXPORT jboolean JNICALL Java_org_oqs_OqsBridge_sig_1verify
  (JNIEnv *env, jobject obj, jlong handle,
   jbyteArray jpk, jbyteArray jmsg, jbyteArray jsig) {

    OQS_SIG *sig = (OQS_SIG*)(intptr_t)handle;
    if (sig == NULL) return JNI_FALSE;

    jsize pk_len = (*env)->GetArrayLength(env, jpk);
    jsize msg_len = (*env)->GetArrayLength(env, jmsg);
    jsize sig_len = (*env)->GetArrayLength(env, jsig);

    uint8_t *pk = malloc(pk_len);
    uint8_t *msg = malloc(msg_len);
    uint8_t *sigbuf = malloc(sig_len);

    (*env)->GetByteArrayRegion(env, jpk, 0, pk_len, (jbyte*)pk);
    (*env)->GetByteArrayRegion(env, jmsg, 0, msg_len, (jbyte*)msg);
    (*env)->GetByteArrayRegion(env, jsig, 0, sig_len, (jbyte*)sigbuf);

    OQS_STATUS st = OQS_SIG_verify(sig, msg, msg_len, sigbuf, sig_len, pk);

    memset(pk,0,pk_len); memset(msg,0,msg_len); memset(sigbuf,0,sig_len);
    free(pk); free(msg); free(sigbuf);

    return (st == OQS_SUCCESS) ? JNI_TRUE : JNI_FALSE;
}

#include <time.h>
#include <inttypes.h>

/* --------- (opcional) ciclos de CPU: x86_64 rdtsc; fallback 0 --------- */
static inline uint64_t read_cpu_cycles(void) {
#if defined(__x86_64__) || defined(__i386__)
    unsigned int lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0ULL;
#endif
}

typedef struct {
    double mean_ms;
    double median_ms;
    double p95_ms;
    uint64_t mean_cycles;
    uint64_t median_cycles;
    uint64_t p95_cycles;
    uint64_t runs;
} op_stats_t;

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    return (ua > ub) - (ua < ub);
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void compute_stats(const double *vals_ms, const uint64_t *vals_cyc,
                          uint64_t n, op_stats_t *out) {
    if (n == 0) { memset(out, 0, sizeof(*out)); return; }

    double *tmp_ms = (double *)malloc(n * sizeof(double));
    uint64_t *tmp_cy = (uint64_t *)malloc(n * sizeof(uint64_t));
    if (!tmp_ms || !tmp_cy) { memset(out, 0, sizeof(*out)); goto done; }

    double sum_ms = 0.0;
    uint64_t sum_cy = 0;
    for (uint64_t i = 0; i < n; i++) { sum_ms += vals_ms[i]; sum_cy += vals_cyc[i]; }

    memcpy(tmp_ms, vals_ms, n * sizeof(double));
    memcpy(tmp_cy, vals_cyc, n * sizeof(uint64_t));
    qsort(tmp_ms, n, sizeof(double), cmp_double);
    qsort(tmp_cy, n, sizeof(uint64_t), cmp_u64);

    uint64_t idx_med = n / 2;
    uint64_t idx_p95 = (uint64_t)((double)n * 0.95);
    if (idx_p95 >= n) idx_p95 = n - 1;

    out->runs = n;
    out->mean_ms = sum_ms / (double)n;
    out->median_ms = tmp_ms[idx_med];
    out->p95_ms = tmp_ms[idx_p95];

    out->mean_cycles = (n == 0) ? 0 : (sum_cy / n);
    out->median_cycles = tmp_cy[idx_med];
    out->p95_cycles = tmp_cy[idx_p95];

done:
    free(tmp_ms);
    free(tmp_cy);
}

/* Run one operation repeatedly until duration_sec is reached. */
typedef OQS_STATUS (*kem_op_fn)(OQS_KEM *, uint8_t *, uint8_t *, uint8_t *, uint8_t *, uint8_t *);

static void run_for_duration(double duration_sec,
                             kem_op_fn op,
                             OQS_KEM *kem,
                             uint8_t *pk, uint8_t *sk, uint8_t *ct, uint8_t *ss_e, uint8_t *ss_d,
                             double **out_ms, uint64_t **out_cycs, uint64_t *out_n) {

    uint64_t cap = 256;
    uint64_t n = 0;
    double *vals_ms = (double *)malloc(cap * sizeof(double));
    uint64_t *vals_cy = (uint64_t *)malloc(cap * sizeof(uint64_t));
    if (!vals_ms || !vals_cy) { *out_ms = NULL; *out_cycs = NULL; *out_n = 0; return; }

    double t0 = now_seconds();
    while (now_seconds() - t0 < duration_sec) {
        if (n == cap) {
            cap *= 2;
            vals_ms = (double *)realloc(vals_ms, cap * sizeof(double));
            vals_cy = (uint64_t *)realloc(vals_cy, cap * sizeof(uint64_t));
            if (!vals_ms || !vals_cy) { *out_ms = NULL; *out_cycs = NULL; *out_n = 0; return; }
        }

        uint64_t c0 = read_cpu_cycles();
        double s0 = now_seconds();

        (void)op(kem, pk, sk, ct, ss_e, ss_d);

        double s1 = now_seconds();
        uint64_t c1 = read_cpu_cycles();

        vals_ms[n] = (s1 - s0) * 1000.0;   /* ms */
        vals_cy[n] = (c1 - c0);
        n++;
    }

    *out_ms = vals_ms;
    *out_cycs = vals_cy;
    *out_n = n;
}

/* Concrete wrappers (keypair / encaps / decaps) */
static OQS_STATUS op_keypair(OQS_KEM *kem, uint8_t *pk, uint8_t *sk, uint8_t *ct, uint8_t *ss_e, uint8_t *ss_d) {
    (void)ct; (void)ss_e; (void)ss_d;
    return OQS_KEM_keypair(kem, pk, sk);
}

static OQS_STATUS op_encaps(OQS_KEM *kem, uint8_t *pk, uint8_t *sk, uint8_t *ct, uint8_t *ss_e, uint8_t *ss_d) {
    (void)sk; (void)ss_d;
    return OQS_KEM_encaps(kem, ct, ss_e, pk);
}

static OQS_STATUS op_decaps(OQS_KEM *kem, uint8_t *pk, uint8_t *sk, uint8_t *ct, uint8_t *ss_e, uint8_t *ss_d) {
    (void)pk; (void)ss_e;
    return OQS_KEM_decaps(kem, ss_d, ct, sk);
}

/* ----------------------------------------------------------------------------
 * JNI entry: benchKem(alg, durationSeconds) -> JSON string with stats
 * ---------------------------------------------------------------------------- */
   JNIEXPORT jstring JNICALL Java_org_oqs_OqsBridge_benchKem
  (JNIEnv *env, jobject obj, jstring jalg, jlong durationSeconds)
{
    const char *alg = (*env)->GetStringUTFChars(env, jalg, NULL);
    if (!alg) return NULL;

    OQS_KEM *kem = OQS_KEM_new(alg);
    if (!kem) {
        (*env)->ReleaseStringUTFChars(env, jalg, alg);
        return (*env)->NewStringUTF(env, "{\"error\":\"unknown_alg\"}");
    }

    uint64_t target_ns = (uint64_t) durationSeconds * 1000000000ULL;
    uint64_t t_start, t_end;

    struct {
        uint64_t runs;
        double mean_ms, median_ms, p95_ms;
    } s_key = {0}, s_enc = {0}, s_dec = {0};

    uint64_t *times_key = malloc(sizeof(uint64_t) * 200000);
    uint64_t *times_enc = malloc(sizeof(uint64_t) * 200000);
    uint64_t *times_dec = malloc(sizeof(uint64_t) * 200000);

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss = malloc(kem->length_shared_secret);
    uint8_t *ss2 = malloc(kem->length_shared_secret);

    /* ------------ keypair loop ------------ */
    t_start = now_ns();
    while (1) {
        t_end = now_ns();
        if (t_end - t_start >= target_ns) break;

        OQS_KEM_keypair(kem, pk, sk);

        uint64_t dt = now_ns() - t_end;
        times_key[s_key.runs++] = dt;
    }

    /* ------------ encaps loop ------------ */
    t_start = now_ns();
    while (1) {
        t_end = now_ns();
        if (t_end - t_start >= target_ns) break;

        OQS_KEM_encaps(kem, ct, ss, pk);

        uint64_t dt = now_ns() - t_end;
        times_enc[s_enc.runs++] = dt;
    }

    /* ------------ decaps loop ------------ */
    t_start = now_ns();
    while (1) {
        t_end = now_ns();
        if (t_end - t_start >= target_ns) break;

        OQS_KEM_decaps(kem, ss2, ct, sk);

        uint64_t dt = now_ns() - t_end;
        times_dec[s_dec.runs++] = dt;
    }

    /* ------------ stats ------------ */
    uint64_t sum_key = 0, sum_enc = 0, sum_dec = 0;

    for (uint64_t i = 0; i < s_key.runs; i++) sum_key += times_key[i];
    for (uint64_t i = 0; i < s_enc.runs; i++) sum_enc += times_enc[i];
    for (uint64_t i = 0; i < s_dec.runs; i++) sum_dec += times_dec[i];

    /* convert to ms */
    s_key.mean_ms = (double)sum_key / s_key.runs / 1e6;
    s_enc.mean_ms = (double)sum_enc / s_enc.runs / 1e6;
    s_dec.mean_ms = (double)sum_dec / s_dec.runs / 1e6;

    /* sort for median / p95 */
    #define SORT(arr, n) qsort(arr, n, sizeof(uint64_t), cmp_uint64)

    SORT(times_key, s_key.runs);
    SORT(times_enc, s_enc.runs);
    SORT(times_dec, s_dec.runs);

    s_key.median_ms = times_key[s_key.runs/2] / 1e6;
    s_enc.median_ms = times_enc[s_enc.runs/2] / 1e6;
    s_dec.median_ms = times_dec[s_dec.runs/2] / 1e6;

    s_key.p95_ms = times_key[(int)(s_key.runs * 0.95)] / 1e6;
    s_enc.p95_ms = times_enc[(int)(s_enc.runs * 0.95)] / 1e6;
    s_dec.p95_ms = times_dec[(int)(s_dec.runs * 0.95)] / 1e6;

    /* ------------ generate JSON ------------ */
    char out[2000];

    snprintf(out, sizeof(out),
        "{"
        "\"alg\":\"%s\","
        "\"duration\":%ld,"
        "\"keypair\":{\"runs\":%llu,\"mean_ms\":%.6f,\"median_ms\":%.6f,\"p95_ms\":%.6f},"
        "\"encaps\":{\"runs\":%llu,\"mean_ms\":%.6f,\"median_ms\":%.6f,\"p95_ms\":%.6f},"
        "\"decaps\":{\"runs\":%llu,\"mean_ms\":%.6f,\"median_ms\":%.6f,\"p95_ms\":%.6f}"
        "}",
        alg, durationSeconds,
        (unsigned long long)s_key.runs, s_key.mean_ms, s_key.median_ms, s_key.p95_ms,
        (unsigned long long)s_enc.runs, s_enc.mean_ms, s_enc.median_ms, s_enc.p95_ms,
        (unsigned long long)s_dec.runs, s_dec.mean_ms, s_dec.median_ms, s_dec.p95_ms
    );

    /* cleanup */
    free(times_key); free(times_enc); free(times_dec);
    free(pk); free(sk); free(ct); free(ss); free(ss2);
    OQS_KEM_free(kem);

    (*env)->ReleaseStringUTFChars(env, jalg, alg);

    return (*env)->NewStringUTF(env, out);
}

