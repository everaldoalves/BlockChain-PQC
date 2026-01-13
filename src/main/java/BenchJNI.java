public class BenchJNI {

    static {
        System.loadLibrary("benchjni");
    }

    public static native long benchNative(int loops, long[] outCTime);

    public static void main(String[] args) {
        int loops = 1000;
        long[] cTime = new long[1];  // receber tempo interno (ns)

        long t0 = System.nanoTime();
        long total = benchNative(loops, cTime);  // retorna tempo do C também
        long t1 = System.nanoTime();

        long javaTotalNs = t1 - t0;
        long cNs = cTime[0];
        long overhead = javaTotalNs - cNs;

        System.out.println("=== OVERHEAD TEST ===");
        System.out.println("Loops: " + loops);
        System.out.println("Tempo total Java→JNI→C→Java: " + javaTotalNs/1e6 + " ms");
        System.out.println("Tempo interno C puro:         " + cNs/1e6 + " ms");
        System.out.println("Overhead real:                " + overhead/1e6 + " ms");
    }
}
