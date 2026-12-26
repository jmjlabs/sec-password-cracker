package io.jmjlabs.pwdauditor.demo;

import io.jmjlabs.pwdauditor.PasswordResilienceAuditor;

public final class DemoEngine {

    public String dispatchJson(String requestJson) {
        String sample = extractJsonString(requestJson, "candidate", "correct-horse-battery-staple-2026!");
        String iterStr = extractJsonString(requestJson, "iterations", "4096");
        int iters = 4096;
        try {
            iters = Integer.parseInt(iterStr.trim());
        } catch (RuntimeException ignored) {
            // default 4096
        }

        PasswordResilienceAuditor.Assessment a = PasswordResilienceAuditor.evaluate(sample, iters);
        StringBuilder report = new StringBuilder();
        report.append("Resilience Tier       : ").append(a.tier()).append('\n');
        report.append("Length / Pool Radix   : ").append(a.length()).append(" chars (radix ").append(a.poolRadix()).append(")\n");
        report.append("Raw -> Effective Bits : ").append(a.rawEntropyBits()).append(" -> ").append(a.effectiveEntropyBits()).append(" bits\n");
        report.append("PBKDF2-SHA256 Preview : ").append(a.pbkdf2DerivedSampleHex()).append('\n');
        report.append("Recommended KDFs      : PBKDF2-HMAC-SHA256 >= ").append(a.recommendedPbkdf2Iterations())
                .append(" iters OR ").append(a.recommendedArgon2Spec()).append("\n\n");
        report.append("--- Defensive Hardening Advisories ---\n");
        for (String adv : a.advisories()) {
            report.append("  * ").append(adv).append('\n');
        }

        StringBuilder resp = new StringBuilder();
        resp.append("{\"ok\":true");
        resp.append(",\"tier\":");
        appendJsonString(a.tier().name(), resp);
        resp.append(",\"effective_bits\":").append(a.effectiveEntropyBits());
        resp.append(",\"radix\":").append(a.poolRadix());
        resp.append(",\"report\":");
        appendJsonString(report.toString().trim(), resp);
        resp.append("}");
        return resp.toString();
    }

    public static String runCliDemo() {
        String[] samples = {"admin1234", "Tr0ub4dor&3", "emerald-charcoal-paper-systems-2026!"};
        StringBuilder out = new StringBuilder();
        out.append("=== sec-password-cracker Defensive Credential Entropy & KDF Cost-Factor Audit ===\n\n");
        for (String s : samples) {
            PasswordResilienceAuditor.Assessment a = PasswordResilienceAuditor.evaluate(s, 2048);
            out.append("SampleLength=").append(a.length())
                    .append(" | Tier=").append(a.tier())
                    .append(" | EffectiveBits=").append(a.effectiveEntropyBits())
                    .append(" | Advisory=").append(a.advisories().get(0)).append('\n');
        }
        return out.toString();
    }

    private static String extractJsonString(String json, String key, String fallback) {
        if (json == null) {
            return fallback;
        }
        String needle = "\"" + key + "\"";
        int kPos = json.indexOf(needle);
        if (kPos < 0) {
            return fallback;
        }
        int colon = json.indexOf(':', kPos + needle.length());
        if (colon < 0) {
            return fallback;
        }
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) {
            i++;
        }
        if (i >= json.length() || json.charAt(i) != '"') {
            return fallback;
        }
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c == '\\' && i < json.length()) {
                char esc = json.charAt(i++);
                switch (esc) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return fallback;
    }

    private static void appendJsonString(String s, StringBuilder sb) {
        sb.append('"');
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> sb.append(c);
                }
            }
        }
        sb.append('"');
    }
}
