import java.util.Arrays;
import java.util.Base64;

public final class PasswordBlocklist {
    private static final byte[] DIGESTS = Base64.getDecoder().decode(
        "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" +
        "+nIzWSjc2bQ=");

    private PasswordBlocklist() { }

    public static boolean contains(byte[] digest) {
        if (digest == null || digest.length != 32) throw new IllegalArgumentException("Invalid digest.");
        int low = 0;
        int high = DIGESTS.length / 32 - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            int comparison = Arrays.compareUnsigned(digest, 0, 32, DIGESTS, middle * 32, (middle + 1) * 32);
            if (comparison == 0) return true;
            if (comparison < 0) high = middle - 1;
            else low = middle + 1;
        }
        return false;
    }
}