# AGENTS.md — `osgi-encryption-test/src/main/java/hu/blackbelt/encryption/services/test`

Test-support OSGi component that exercises the configuration decryptor on live configuration.

| File | Purpose |
| --- | --- |
| `ConfigTest.java` | OSGi component binding every `Encryptor` and the `ConfigDecryptor`. On activate and modify, `updateConfig` decrypts only values `isEncrypted` reports, then logs `KEY` and `VALUE` (decrypted, or the original for plain values) at DEBUG level, so plaintext values reach the log. Decrypted values are used only for that log line. |
