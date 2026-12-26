package io.jmjlabs.pwdauditor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.jmjlabs.pwdauditor.demo.DemoEngine;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class PasswordResilienceAuditorTest {

    @Test
    void penalizesSequentialAndCommonPatternsWhileRewardingLongPassphrases() {
        var weak = PasswordResilienceAuditor.evaluate("password1234", 1000);
        assertEquals(PasswordResilienceAuditor.Tier.WEAK, weak.tier());
        assertTrue(weak.effectiveEntropyBits() < weak.rawEntropyBits());

        var strong = PasswordResilienceAuditor.evaluate("kochi-harbor-emerald-vault-2026!", 1000);
        assertEquals(PasswordResilienceAuditor.Tier.HIGH_ENTROPY, strong.tier());
        assertTrue(strong.effectiveEntropyBits() > 100.0);
    }

    @Test
    void matchesRfc6070Pbkdf2AndSha256Vectors() {
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        byte[] sha = CryptoCore.sha256("abc".getBytes(StandardCharsets.US_ASCII));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", CryptoCore.toHex(sha));

        // RFC 7914 / PBKDF2-HMAC-SHA256("password", "salt", c=1, dkLen=32)
        byte[] dk = CryptoCore.pbkdf2HmacSha256(
                "password".toCharArray(),
                "salt".getBytes(StandardCharsets.US_ASCII),
                1,
                32
        );
        assertEquals("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", CryptoCore.toHex(dk));
    }

    @Test
    void demoEngineProducesAuditJson() {
        DemoEngine eng = new DemoEngine();
        String out = eng.dispatchJson("{\"candidate\":\"admin1234\"}");
        assertTrue(out.contains("\"tier\":\"WEAK\""));
        assertTrue(DemoEngine.runCliDemo().contains("HIGH_ENTROPY"));
    }
}
