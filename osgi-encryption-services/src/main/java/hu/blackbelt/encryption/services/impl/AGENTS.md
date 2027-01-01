# AGENTS.md — `osgi-encryption-services/src/main/java/hu/blackbelt/encryption/services/impl`

Implementations of the encryption services. `StringEncryptor` and `StringDigester` are Jasypt-backed OSGi components. `OsgiConfigDecryptor` resolves `ENC(...)` configuration values.

| File | Purpose |
| --- | --- |
| `Activator.java` | `BundleActivator` with a `BundleTracker`. When an ACTIVE bundle can load `org.bouncycastle.jce.provider.BouncyCastleProvider`, it registers it. Bug: `providers` stays an empty list, so the provider is never stored and never removed when the bundle stops. |
| `BaseConfigDecryptor.java` | Abstract `ConfigDecryptor`. Decrypts `ENC(text)` and `ENC(text, alias)` with `getEncryptor(alias)`. Other values pass through unchanged. If no encryptor is found, the original `ENC(...)` text is returned. |
| `OperationStats.java` | Counters for one operation kind. `setProcessingTime(long)` adds one request and the time; `incrementErrors()` counts failures. Implements the metrics `OperationStats` getters. |
| `OsgiConfigDecryptor.java` | OSGi component for `ConfigDecryptor`. Finds an `Encryptor` with filter `(encryptor.alias=...)`, or with no filter when the alias is null. A missing encryptor or a failed lookup is logged as an error and `getEncryptor` returns null, so `decrypt` returns the `ENC(...)` text. An invalid filter throws `IllegalStateException`. |
| `StringDigester.java` | Jasypt-backed `Digester` component. Builds `StandardStringDigester` lazily from `digest_algorithm`, iterations and salt size. Registers digest and validation stats. Bug: the validation stats get `digest_algorithm` as their alias, not `digester_alias`. |
| `StringEncryptor.java` | Jasypt-backed `Encryptor` component with password, password file, env and system-property sources. Builds `StandardPBEStringEncryptor` lazily; `PasswordFileWatcher` reloads on file change. Keys `enrcyption_outputType` and `enrcyption_keyObtentionIterations` are misspelled. `loadPasswordFromFile` returns the decoder's `array()`, which can carry trailing NUL chars for multi-byte UTF-8 passwords. |
