# AGENTS.md — `osgi-encryption-karaf-commands/src/main/java/hu/blackbelt/encryption/karaf/commands`

Apache Karaf shell commands in scope `jasypt`: `encrypt`, `decrypt`, `digest` and `info`, with completers for algorithm and output type.

| File | Purpose |
| --- | --- |
| `Decrypt.java` | Command `jasypt:decrypt` with required `--algorithm`, plus `--provider`, `--password`, `--password-env`, `--password-prop` and `--outputType` (default `BASE64`). Bug: `--password-prop` is passed to `setPasswordEnvName`, so the value is read as an environment variable name. Prints the result of `StandardPBEStringEncryptor.decrypt`. |
| `Digest.java` | Command `jasypt:digest`. Prints the digest of `text`, or with `--digest` prints whether `text` matches it. Default `--algorithm` is `SHA`, default output is `HEXADECIMAL`. Argument description says "Text to encrypt", a copy-paste. |
| `DigestAlgorithmCompleter.java` | Completer for `--algorithm` of digest. Adds `toString()` of each algorithm from `AlgorithmRegistry.getAllDigestAlgorithms()`. |
| `Encrypt.java` | Command `jasypt:encrypt`: encrypts `text` with required `--algorithm`. Password comes from `--password`, `--password-env` or `--password-prop`. `--password` puts the password on the command line, where shell history and process listings can show it. Default output type is `BASE64`. |
| `Info.java` | Command `jasypt:info`. Prints digest and PBE algorithms from `AlgorithmRegistry`. |
| `OutputTypeCompleter.java` | Completer for `--outputType`. `BASE64` is the string `bas64`, a typo. The completer offers only `bas64` and `hexadecimal`, so the correct spelling is never suggested. |
| `PBEAlgorithmCompleter.java` | Completer for `--algorithm` of encrypt and decrypt. Adds `toString()` of each algorithm from `AlgorithmRegistry.getAllPBEAlgorithms()`. |
