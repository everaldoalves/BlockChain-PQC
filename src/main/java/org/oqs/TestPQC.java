package org.oqs;

import java.util.Arrays;

public class TestPQC {
    static long nsToMs(long ns){ return ns/1_000_000; }

    // ================================
    //      SIGNATURE BENCHMARK
    // ================================
    public static Stats measureSig(OqsBridge b, String sigName, int iters) {
        long handle = b.sigNew(sigName);
        if (handle == 0) throw new RuntimeException("SIG not available: "+sigName);

        byte[][] kp = b.sigKeypair(handle);
        byte[] pk = kp[0];
        byte[] sk = kp[1];
        byte[] msg = "hello besu pqc test".getBytes();

        long[] times = new long[iters];
        for (int i=0;i<iters;i++){
            long t0 = System.nanoTime();
            byte[] sig = b.sigSign(handle, sk, msg);
            long t1 = System.nanoTime();

            if (!b.sigVerify(handle, pk, msg, sig))
                throw new RuntimeException("verify failed");

            times[i] = t1 - t0;
        }

        int siglen = b.sigSign(handle, sk, msg).length;
        b.sigFree(handle);

        return new Stats(times, pk.length, siglen);
    }

    // ================================
    //       KEM BENCHMARK (NOVO)
    // ================================
    public static Stats measureKem(OqsBridge b, String kemName, int iters) {
        long handle = b.kemNew(kemName);
        if (handle == 0) throw new RuntimeException("KEM not available: "+kemName);

        byte[][] kp = b.kemKeypair(handle);
        byte[] pk = kp[0];
        byte[] sk = kp[1];

        long[] times = new long[iters];

        for (int i=0;i<iters;i++) {
            long t0 = System.nanoTime();
            byte[][] enc = b.kemEncaps(handle, pk);
            byte[] ct = enc[0];
            byte[] ss1 = enc[1];

            byte[] ss2 = b.kemDecaps(handle, ct, sk);
            long t1 = System.nanoTime();

            if (!Arrays.equals(ss1, ss2))
                throw new RuntimeException("KEM shared secret mismatch!");

            times[i] = t1 - t0;
        }

        int ctLen = b.kemEncaps(handle, pk)[0].length;
        b.kemFree(handle);

        return new Stats(times, pk.length, ctLen);
    }

    // ================================
    //            MAIN
    // ================================
    public static void main(String[] args) throws Exception {
        OqsBridge b = new OqsBridge();
        int iters = 50;

        // ---- SIGNATURES ----
        String[] sigs = {"ML-DSA-44", "Falcon-512", "SLH_DSA_PURE_SHA2_128F"};
        for (String s : sigs) {
            System.out.println("=== SIG: " + s);
            Stats st = measureSig(b, s, iters);
            System.out.println(st.summary("sig"));
        }

        // ---- KEMs ----
        String[] kems = {"ML-KEM-512","NTRU-HPS-2048-509"};
        for (String k : kems) {
            System.out.println("=== KEM: " + k);
            Stats st = measureKem(b, k, iters);
            System.out.println(st.summary("ct"));
        }
    }

    // ================================
    //          STATS CLASS
    // ================================
    static class Stats {
        long[] times;
        int pklen;
        int outlen;

        Stats(long[] times, int pklen, int outlen){
            this.times = times;
            this.pklen=pklen;
            this.outlen=outlen;
        }

        String summary(String label){
            long[] copy = Arrays.copyOf(times, times.length);
            Arrays.sort(copy);

            double mean = Arrays.stream(copy).average().orElse(0)/1e6;
            double median = copy[copy.length/2]/1e6;
            double p95 = copy[(int)Math.ceil(copy.length*0.95)-1]/1e6;

            return String.format(
                "PK=%d %s=%d | mean=%.3fms median=%.3fms p95=%.3fms",
                pklen, label, outlen, mean, median, p95
            );
        }
    }
}

