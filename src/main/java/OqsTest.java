public class OqsTest {
    static {
        System.loadLibrary("oqs_jni");
    }

    public native String getLibOqsVersion();

    public static void main(String[] args) {
        System.out.println("liboqs version: " + new OqsTest().getLibOqsVersion());
    }
}
