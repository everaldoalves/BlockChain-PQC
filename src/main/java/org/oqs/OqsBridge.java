package org.oqs;

public class OqsBridge {
    static {
        System.loadLibrary("oqs_jni"); // liboqs_jni.so
    }

    /* =====================================================================
     *                           KEM (JNI Natives)
     * ===================================================================== */

    private native long     kem_new(String alg);
    private native void     kem_free(long kemPtr);

    // { publicKey, secretKey }
    private native byte[][] kem_keypair(long kemPtr);

    // { ciphertext, sharedSecret }
    private native byte[][] kem_encaps(long kemPtr, byte[] publicKey);

    // sharedSecret
    private native byte[]   kem_decaps(long kemPtr, byte[] ciphertext, byte[] secretKey);

    /* =====================================================================
     *                        Signatures (JNI Natives)
     * ===================================================================== */

    private native long     sig_new(String alg);
    private native void     sig_free(long sigPtr);

    // { publicKey, secretKey }
    private native byte[][] sig_keypair(long sigPtr);

    // signature bytes
    private native byte[]   sig_sign(long sigPtr, byte[] secretKey, byte[] message);

    // boolean
    private native boolean  sig_verify(long sigPtr, byte[] publicKey, byte[] message, byte[] signature);

    public native String benchKem(String alg, long durationSeconds);

    /* =====================================================================
     *                          KEM Java Wrappers
     * ===================================================================== */

    public long kemNew(String alg) {
        return kem_new(alg);
    }

    public void kemFree(long ptr) {
        kem_free(ptr);
    }

    public byte[][] kemKeypair(long ptr) {
        return kem_keypair(ptr);
    }

    public byte[][] kemEncaps(long ptr, byte[] pk) {
        return kem_encaps(ptr, pk);
    }

    public byte[] kemDecaps(long ptr, byte[] ct, byte[] sk) {
        return kem_decaps(ptr, ct, sk);
    }


    /* =====================================================================
     *                     Signature Java Wrappers
     * ===================================================================== */

    public long sigNew(String alg) {
        return sig_new(alg);
    }

    public void sigFree(long ptr) {
        sig_free(ptr);
    }

    public byte[][] sigKeypair(long ptr) {
        return sig_keypair(ptr);
    }

    public byte[] sigSign(long ptr, byte[] sk, byte[] msg) {
        return sig_sign(ptr, sk, msg);
    }

    public boolean sigVerify(long ptr, byte[] pk, byte[] msg, byte[] sig) {
        return sig_verify(ptr, pk, msg, sig);
    }
}

