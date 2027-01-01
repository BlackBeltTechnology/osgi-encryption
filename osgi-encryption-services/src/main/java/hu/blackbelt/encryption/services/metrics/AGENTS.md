# AGENTS.md — `osgi-encryption-services/src/main/java/hu/blackbelt/encryption/services/metrics`

Public metrics contract for the encryption services.

| File | Purpose |
| --- | --- |
| `OperationStats.java` | Interface with enum `Type` (ENCRYPTION, DECRYPTION, DIGEST, VALIDATE_DIGEST) and getters `getTotalProcessingTime`, `getRequestCounter`, `getErrorCounter`. Registered as an OSGi service with alias and type properties by the impl classes. |
