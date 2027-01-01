# AGENTS.md — `osgi-encryption-services/src/main/java/hu/blackbelt/encryption/services/internal`

Internal file-watching support for password files.

| File | Purpose |
| --- | --- |
| `FileWatcher.java` | `Runnable` that watches the parent directory of one file with a `WatchService` and calls `onCreate`, `onModify` or `onDelete` for that file. `stop()` only sets a flag, while `run` blocks in `watchService.take()`, so the thread stays blocked until the next event. A path without a parent fails in `run` with NullPointerException. Errors go to `printStackTrace`. |
