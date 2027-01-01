# AGENTS.md — `osgi-encryption-itest/src/test/java/hu/blackbelt/encryption`

Pax Exam integration test for the encryption feature in Karaf. Only starts the `osgi-encryption` feature and checks nothing beyond that.

| File | Purpose |
| --- | --- |
| `EncryptionITest.java` | Pax Exam test loading the `osgi-encryption` feature. Its only test, `testEncryption`, asserts `Assert.assertTrue(true)`, so it verifies that the container starts and nothing more. |
| `KarafFeatureProvider.java` | Pax Exam helper, near-copy of the email module's: `karafConfig(Class)`, `configureVmOptions` without the endorsed library path, `getOsgiService`, `waitWebPage`. Not shared with the email module. |
