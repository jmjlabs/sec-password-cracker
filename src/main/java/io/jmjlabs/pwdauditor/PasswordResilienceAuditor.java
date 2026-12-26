package io.jmjlabs.pwdauditor;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class PasswordResilienceAuditor {
    private static final Set<String> COMMON_WEAK_SUBSTRINGS = Set.of(
            "password", "123456", "qwerty", "admin", "welcome", "letmein", "iloveyou", "monkey", "dragon"
    );

    private PasswordResilienceAuditor() {}

    public enum Tier {
        WEAK,
        MODERATE,
        STRONG,
        HIGH_ENTROPY
    }

    public record Assessment(
            int length,
            int poolRadix,
            double rawEntropyBits,
            double effectiveEntropyBits,
            Tier tier,
            String pbkdf2DerivedSampleHex,
            int recommendedPbkdf2Iterations,
            String recommendedArgon2Spec,
            List<String> advisories
    ) {}

    public static Assessment evaluate(String candidate, int pbkdf2DemoIterations) {
        if (candidate == null) {
            candidate = "";
        }
        int len = candidate.codePointCount(0, candidate.length());
        boolean hasLower = false;
        boolean hasUpper = false;
        boolean hasDigit = false;
        boolean hasSymbol = false;
        boolean hasUnicode = false;
        Set<Integer> uniqueChars = new HashSet<>();

        for (int i = 0; i < candidate.length(); ) {
            int cp = candidate.codePointAt(i);
            uniqueChars.add(cp);
            if (cp >= 'a' && cp <= 'z') {
                hasLower = true;
            } else if (cp >= 'A' && cp <= 'Z') {
                hasUpper = true;
            } else if (cp >= '0' && cp <= '9') {
                hasDigit = true;
            } else if (cp > 127) {
                hasUnicode = true;
            } else {
                hasSymbol = true;
            }
            i += Character.charCount(cp);
        }

        int radix = 0;
        if (hasLower) {
            radix += 26;
        }
        if (hasUpper) {
            radix += 26;
        }
        if (hasDigit) {
            radix += 10;
        }
        if (hasSymbol) {
            radix += 32;
        }
        if (hasUnicode) {
            radix += 100;
        }

        double rawBits = (len == 0 || radix == 0) ? 0.0 : (len * (Math.log(radix) / Math.log(2.0)));
        double penaltyFactor = 1.0;
        List<String> advisories = new ArrayList<>();

        if (len < 12) {
            advisories.add("Increase minimum length to >= 15 characters (multi-word passphrase preferred).");
        }
        String lower = candidate.toLowerCase(Locale.ROOT);
        for (String weak : COMMON_WEAK_SUBSTRINGS) {
            if (lower.contains(weak)) {
                penaltyFactor *= 0.45;
                advisories.add("Remove predictable dictionary/keyboard sequence '" + weak + "'.");
                break;
            }
        }
        if (len >= 4 && uniqueChars.size() <= Math.max(2, len / 3)) {
            penaltyFactor *= 0.55;
            advisories.add("High character repetition reduces effective search space.");
        }
        if (hasSequentialRun(candidate, 4)) {
            penaltyFactor *= 0.70;
            advisories.add("Avoid monotonic ASCII sequences (e.g., 'abcd' or '1234').");
        }

        double effectiveBits = round2(rawBits * penaltyFactor);
        Tier tier;
        if (effectiveBits < 45.0 || len < 8) {
            tier = Tier.WEAK;
        } else if (effectiveBits < 65.0) {
            tier = Tier.MODERATE;
        } else if (effectiveBits < 90.0) {
            tier = Tier.STRONG;
        } else {
            tier = Tier.HIGH_ENTROPY;
        }

        if (advisories.isEmpty()) {
            advisories.add("Credential meets length and entropy diversity baselines; pair with memory-hard KDF storage.");
        }

        int safeDemoIters = Math.max(1000, Math.min(25_000, pbkdf2DemoIterations));
        byte[] salt = "jmjlabs-kdf-audit-salt".getBytes(StandardCharsets.UTF_8);
        byte[] dk = CryptoCore.pbkdf2HmacSha256(candidate.toCharArray(), salt, safeDemoIters, 32);

        return new Assessment(
                len,
                radix,
                round2(rawBits),
                effectiveBits,
                tier,
                CryptoCore.toHex(dk),
                600_000,
                "Argon2id (m=65536 KiB, t=3, p=4)",
                advisories
        );
    }

    private static boolean hasSequentialRun(String s, int runLen) {
        if (s.length() < runLen) {
            return false;
        }
        int asc = 1;
        int desc = 1;
        for (int i = 1; i < s.length(); i++) {
            int diff = s.charAt(i) - s.charAt(i - 1);
            asc = (diff == 1) ? (asc + 1) : 1;
            desc = (diff == -1) ? (desc + 1) : 1;
            if (asc >= runLen || desc >= runLen) {
                return true;
            }
        }
        return false;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
