# AGENTS.md — `osgi-encryption-services/src/main/java/hu/blackbelt/encryption/services`

Public API of the encryption services: the `Encryptor`, `Digester` and `ConfigDecryptor` interfaces. Implementations are in `impl`.

| File | Purpose |
| --- | --- |
| `ConfigDecryptor.java` | Interface: `decrypt(String)` returns the plain configuration value; `isEncrypted(String)` tells whether a value is encrypted. Implemented by BaseConfigDecryptor in impl. |
| `Digester.java` | Interface: `getAlias()`, `digest(String)` and `matches(String, String)`. Creates a digest of a message and checks a message against a digest. Salt and iterations are the implementation's concern. |
| `Encryptor.java` | Interface: `getAlias()`, `encrypt(String)` and `decrypt(String)`. `decrypt` takes the output of `encrypt`. |
