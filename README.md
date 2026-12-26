# sec-password-cracker

Defensive credential entropy analyzer and RFC 2898 `PBKDF2-HMAC-SHA256` key-stretching resilience auditor in Java 25 LTS evaluating pattern penalties, repetition decay, and memory-hard KDF hardening parameters with a TeaVM AOT browser playground.

## System Intention & Functional Specification

`sec-password-cracker` models credential resistance from a strictly defensive posture—quantifying entropy degradation and demonstrating key-derivation work factors without performing hash cracking or brute-force guessing:

- **Combinatorial & Pattern-Adjusted Bit Entropy:** Computes alphabet radix across character classes (`a-z`, `A-Z`, `0-9`, ASCII symbols, Unicode), then applies structural penalties for common dictionary substrings, low unique-character diversity, and monotonic ASCII runs (`abcd`, `1234`).
- **Pure-Java PBKDF2-HMAC-SHA256 Stretching & KDF Guidance:** Derives 256-bit stretched keys via pure-Java FIPS 180-4 SHA-256 + RFC 2104 HMAC and recommends modern defensive work factors (`PBKDF2 >= 600,000` rounds or `Argon2id m=64 MiB, t=3, p=4`).

## Architecture & Data Flow

```text
  Candidate Passphrase
           |
           v
 +--------------------------------------------------------+
 |                  sec-password-cracker                  |
 |  Radix & Sequence Scorer -> PBKDF2-HMAC-SHA256 Stretch |
 +--------------------------------------------------------+
           |
           v
   Resilience Tier + Effective Bits + KDF Hardening Advice
```

## Module Responsibilities

| Module / File | Responsibility |
| :--- | :--- |
| `CryptoCore.java` | Pure-Java FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and RFC 2898 PBKDF2-HMAC-SHA256 with temporary byte zeroization. |
| `PasswordResilienceAuditor.java` | Code-point radix analyzer, sequence/repetition penalty model, and KDF recommendation builder. |
| `demo/DemoEngine.java` | Pure-Java evaluation bridge shared by `--demo` and TeaVM. |
| `src/teavm/java/.../WebBridge.java` | TeaVM `@JSFunctor` bridge exporting `window.jmjDemoDispatch`. |
| `cli/Main.java` | CLI entrypoint supporting `--iterations` and `--demo`. |

## Design Decisions & Trade-offs

- **Length Over Compulsory Composition Rules:** Aligned with NIST SP 800-63B guidance, multi-word passphrases achieve higher effective bit-entropy than short complex tokens containing predictable keyboard substitutions.
- **Explicit Byte Zeroization in KDF:** `pbkdf2HmacSha256` accepts `char[]` and overwrites intermediate UTF-8 password byte arrays (`Arrays.fill(pwdBytes, (byte) 0)`) immediately after derivation.

## Time & Space Complexity

*Note: Complexity reflects passphrase length $L$ code points and PBKDF2 iteration count $C$.*

| Operation | Time Complexity | Space Complexity |
| :--- | :--- | :--- |
| Entropy & Sequence Analysis | $O(L)$ | $O(L)$ unique code-point set |
| `PBKDF2-HMAC-SHA256` ($C$ rounds) | $O(C + L)$ | $O(1)$ (`64`-byte HMAC pads) |

## Edge Cases Handled

- **Surrogate-Safe Unicode Counting:** Iterates via `codePointAt` / `Character.charCount` so Astral-plane symbols count accurately as single code points.
- **Empty Inputs:** Evaluates `""` cleanly to `0.0` effective bits (`WEAK`) without `Math.log(0)` `NaN` propagation.

## Usage & Verification Commands

```bash
make lint
make test
make build
make demo
make build-pages

# Audit a sample passphrase from the CLI
java -jar target/sec-password-cracker.jar --iterations 8192 "emerald-paper-vault-2026!"
```

## Key Engineering Learnings

- **Why Fast Hashes Fail Credential Storage:** Raw SHA-256 evaluates in nanoseconds, whereas stretching via hundreds of thousands of `PBKDF2` rounds or memory-hard `Argon2id` lanes raises per-guess verification cost by orders of magnitude while remaining sub-second for legitimate logins.
