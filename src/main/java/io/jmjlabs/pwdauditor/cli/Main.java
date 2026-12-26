package io.jmjlabs.pwdauditor.cli;

import io.jmjlabs.pwdauditor.PasswordResilienceAuditor;
import io.jmjlabs.pwdauditor.demo.DemoEngine;

public final class Main {
    private Main() {}

    public static void main(String[] args) {
        int iters = 4096;
        String candidate = null;

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--demo", "-demo" -> {
                    System.out.print(DemoEngine.runCliDemo());
                    return;
                }
                case "--iterations", "-i" -> iters = Integer.parseInt(args[++i]);
                default -> candidate = a;
            }
        }

        if (candidate == null) {
            System.err.println("usage: sec-password-cracker [--iterations N] <candidate-passphrase>");
            System.exit(2);
            return;
        }

        PasswordResilienceAuditor.Assessment res = PasswordResilienceAuditor.evaluate(candidate, iters);
        System.out.println("Tier           : " + res.tier());
        System.out.println("Effective Bits : " + res.effectiveEntropyBits());
        System.out.println("PBKDF2 Target  : >= " + res.recommendedPbkdf2Iterations() + " iterations");
        System.out.println("Argon2 Target  : " + res.recommendedArgon2Spec());
        for (String adv : res.advisories()) {
            System.out.println("Advisory       : " + adv);
        }
    }
}
