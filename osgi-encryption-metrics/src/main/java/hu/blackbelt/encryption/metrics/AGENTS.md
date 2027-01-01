# AGENTS.md — `osgi-encryption-metrics/src/main/java/hu/blackbelt/encryption/metrics`

OSGi component that exports every `OperationStats` service as a JMX MBean.

| File | Purpose |
| --- | --- |
| `JmxOperationStatsProvider.java` | OSGi component registering one `Stats` MBean per `OperationStats` service, named `packageName:type=...,name=alias`. Default `jmx_package` is `hu.blackbelt.encryption`. `registerStats` and `unregisterStats` are bound dynamically. `updateStats` logs an error and is never bound. `mbeans` is a plain `HashMap` written from bind threads. |
