# AGENTS.md — `osgi-encryption-metrics/src/main/java/hu/blackbelt/encryption/jmx`

JMX management interface for the encryption operation statistics.

| File | Purpose |
| --- | --- |
| `Stats.java` | Standard MBean `Stats` implementing `StatsMBean`. Delegates `getTotalProcessingTime`, `getRequestCounter` and `getErrorCounter` to the wrapped `OperationStats`. Read-only. |
| `StatsMBean.java` | Standard MBean interface with three getters: `getTotalProcessingTime`, `getRequestCounter`, `getErrorCounter`. Declares no setters. |
