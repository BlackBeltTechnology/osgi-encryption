# OSGi Encryption - Project Documentation

## Project Overview


**Repository:** BlackBeltTechnology/osgi-encryption
**License:** Apache License 2.0
**Java Version:** 11 (source/target), build requires Java 21
**Build System:** Maven 3.9.4+ with Apache Felix Bundle Plugin for OSGi packaging

1. Wraps [Jasypt](http://www.jasypt.org) encryption library as OSGi Declarative Services (DS 1.3) components, providing encrypt/decrypt/digest operations as registered OSGi services
2. Supports multiple concurrent encryptor instances identified by aliases, with configurable algorithms, password sources (direct, environment variable, system property, file), and automatic password file watching
3. Integrates with OSGi ConfigAdmin to transparently decrypt `ENC(value)` and `ENC(value, alias)` wrapped configuration values
4. Provides JMX MBeans for monitoring encryption operation counts, error counts, and processing times
5. Includes Apache Karaf shell commands (`jasypt:encrypt`, `jasypt:decrypt`, `jasypt:digest`, `jasypt:info`) and a Karaf feature descriptor for one-command installation

## Code Instructions

1. First think through the problem, read the codebase for relevant files.
2. Before you make any major changes, check in with me and I will verify the plan.
3. Please every step of the way just give me a high level explanation of what changes you made.
4. Make every task and code change you do as simple as possible. We want to avoid making any massive or complex changes. Every change should impact as little code as possible. Everything is about simplicity.
5. Maintain a documentation file that describes how the architecture of the app works inside and out.
6. Never speculate about code you have not opened. If the user references a specific file, you MUST read the file before answering. Make sure to investigate and read relevant files BEFORE answering questions about the codebase. Never make any claims about code before investigating unless you are certain of the correct answer - give grounded and hallucination-free answers.
7. For implementation use TDD (Test-Driven Development): write or update tests first to define the expected behaviour, verify they fail, then write the minimal implementation to make them pass.
8. Use DRY (Don't Repeat Yourself): extract reusable logic into separate classes, utilities, or components. If the same pattern appears in multiple places, refactor it into a shared helper.

## Directory Structure

```
osgi-encryption/
├── pom.xml                              # Reactor POM (version: ${revision} = 1.1.0-SNAPSHOT)
├── README.md                            # Quick start guide
├── CONTRIBUTING.md                      # Development and submission guidelines
├── LICENSE.txt                          # Apache 2.0 license
├── mvnw / mvnw.cmd                     # Maven wrapper scripts
├── logback-test.xml                     # Shared test logging configuration
├── .github/
│   ├── workflows/                       # GitHub Actions CI/CD pipelines
│   └── CIFLOW.md                        # Branching and CI documentation
├── osgi-encryption-services/            # Core encryption DS components
├── osgi-encryption-metrics/             # JMX statistics provider
├── osgi-encryption-karaf-commands/      # Karaf shell commands
├── osgi-encryption-karaf-features/      # Karaf feature XML descriptor
├── osgi-encryption-test/                # Sample DS components for testing
└── osgi-encryption-itest/               # Pax Exam integration tests
```

## Core Modules

### Encryption Services Layer

| Module | Type | Purpose |
|--------|------|---------|
| `osgi-encryption-services/` | OSGi Bundle | Core encryption/decryption/digest service implementations. Defines `Encryptor`, `Digester`, and `ConfigDecryptor` interfaces with Jasypt-backed DS components. Handles password file watching and BouncyCastle provider registration. |

### Monitoring & Operations

| Module | Type | Purpose |
|--------|------|---------|
| `osgi-encryption-metrics/` | OSGi Bundle | JMX MBean provider that dynamically tracks `OperationStats` services and exposes them as `StatsMBean` instances under `hu.blackbelt.encryption:type={type},name={alias}`. |
| `osgi-encryption-karaf-commands/` | OSGi Bundle | Karaf shell commands under `jasypt:` scope — `encrypt`, `decrypt`, `digest`, `info`. Includes tab completers for algorithms and output types. |

### Deployment & Testing

| Module | Type | Purpose |
|--------|------|---------|
| `osgi-encryption-karaf-features/` | Feature descriptor | Karaf feature XML that installs SCR + Jasypt dependencies and the three runtime bundles. |
| `osgi-encryption-test/` | OSGi Bundle | Sample `ConfigTest` DS component demonstrating encrypted configuration usage. |
| `osgi-encryption-itest/` | Test module | Pax Exam integration tests that boot a Karaf container with the encryption feature installed. |

## Technology Stack

### Core Technologies
- **Jasypt 1.9.2** — PBE encryption, message digesting, with configurable algorithms
- **OSGi Core 6.0.0 / Compendium 6.0.0** — Service registry, Declarative Services 1.3, ConfigAdmin
- **Apache Karaf 4.4.7** — Runtime container, feature deployment, shell commands
- **Apache Felix Maven Bundle Plugin 5.1.2** — OSGi bundle packaging
- **Lombok 1.18.34** — Boilerplate reduction via annotation processing

### Build & Quality
- **Maven 3.9.4+** with `flatten-maven-plugin` for CI-friendly `${revision}` version resolution
- **JUnit Jupiter 5.6.2** for unit tests, **Pax Exam 4.13.5** for OSGi integration tests
- **Mockito 3.0.0** and **Hamcrest 2.1** for test assertions
- **JaCoCo 0.8.12** for code coverage, **SonarQube** for quality analysis
- **SLF4J 2.0.16 / Logback 1.5.12** for logging

## Build Commands

```sh
# Full build (compile, test, package, install to local repo)
mvn clean install

# Run tests only
mvn clean test

# Run a single test class
mvn -pl osgi-encryption-services -Dtest=ClassName test

# Run integration tests (boots Karaf container)
mvn -pl osgi-encryption-itest verify

# Build with coverage report
mvn clean install jacoco:report

# Skip all modules (parent POM only)
mvn clean install -DskipModules=true
```

The Maven wrapper (`./mvnw`) is included for environments without a system Maven installation.

### Maven Profiles

| Profile | Purpose |
|---------|---------|
| `modules` | Active by default — includes all submodules in the reactor build |
| `sign-artifacts` | Signs artifacts with GPG (for release deployments) |
| `release-judong` | Deploys to JUDO Nexus repository (nexus.judo.technology) |
| `release-central` | Deploys to Maven Central via Sonatype OSSRH |
| `release-p2-judong` | Uploads P2 repository to JUDO Nexus |
| `generate-github-asciidoc-diagrams` | Generates PNG diagrams from AsciiDoc sources |
| `update-source-code-license` | Updates Apache 2.0 license headers on all source files |

## Key Configuration Files

| File | Purpose |
|------|---------|
| `pom.xml` | Reactor POM: version properties, dependency management, plugin configuration, profiles |
| `logback-test.xml` | Shared Logback configuration for all module test runs |
| `.mvn/extensions.xml` | Maven extensions (flatten plugin) |
| `osgi-encryption-karaf-features/src/main/feature/feature.xml` | Karaf feature descriptor defining runtime bundle set |
| `.github/workflows/build.yml` | Main CI pipeline: build, test, deploy, tag, release |
| `.github/workflows/release.yml` | Manual release workflow: creates version PRs on master and develop |

## Development Environment

**Required:**
- Java 21 JDK (Zulu distribution recommended, as used in CI)
- Maven 3.9.4+ (or use `./mvnw`)
- IDE with Lombok plugin support

**Recommended:**
- Apache Karaf 4.4.7 for local testing of feature installation
- JConsole or VisualVM for JMX metrics inspection

## Git Workflow

- **Main Branch:** `develop`
- **Release Branch:** `master` (latest stable release)
- **Versioning:** `${revision}` property, currently `1.1.0-SNAPSHOT`
- **Branch naming:** `feature/JNG-xxxx_description`, `bugfix/JNG-xxxx_description`, `release/x.y.z`
- **Rule:** Every commit must reference a JIRA ticket in `JNG-xxxx` format

## Important Notes

1. **OSGi DS configuration is required** — `StringEncryptor` and `StringDigester` use `ConfigurationPolicy.REQUIRE`, meaning they will not activate without a matching OSGi configuration.
2. **Multiple encryptor instances** are supported — each identified by an `encryptor.alias` service property. `OsgiConfigDecryptor` looks up encryptors by alias when processing `ENC(value, alias)` patterns.
3. **Password file watching** — When a password is loaded from a file, `FileWatcher` monitors changes and triggers configuration reload via ConfigAdmin, causing the encryptor to reinitialize with the new password.
4. **PAX-JDBC compatibility** — `StringEncryptor` also registers as `org.jasypt.encryption.StringEncryptor`, which PAX-JDBC can use to decrypt JDBC connection passwords transparently.
5. **BouncyCastle registration** — The `Activator` class dynamically registers the BouncyCastle security provider when the bundle starts, making additional PBE algorithms available.
6. **Integration tests take time** — Pax Exam boots a full Karaf container; the Surefire timeout is 30 minutes.
7. **Karaf commands use `jasypt:` scope** — Commands are `jasypt:encrypt`, `jasypt:decrypt`, `jasypt:digest`, `jasypt:info`.

## Related Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md) — Development environment setup, code conventions, PR submission
- [.github/CIFLOW.md](.github/CIFLOW.md) — Branching strategy, version numbering, CI/CD pipeline details
- [README.md](README.md) — Quick start and Karaf installation instructions

<!-- dox-doctrine -->
## Documentation Update Protocol (WRITE discipline)

Per-directory `AGENTS.md` files form a tree. Each directory `AGENTS.md` is the
per-file record for the files in that directory. This module-root `AGENTS.md`
holds doctrine + architecture pointers only — never a per-file index.

**Keep the root lean.** This file loads into every agent turn — every byte costs
tokens on every turn. A verbose root file buries the rules the model must follow
(signal dilution) and measurably degrades adherence; a lean file keeps doctrine
salient. Default assumption: your update does NOT belong in the root — route it
by the table below.

**Route every doc update by kind:**

| Kind of update | Goes in |
|---|---|
| New file in a directory, or its per-file detail / change history | Nearest directory `AGENTS.md`. Add a `` | `<basename>` | <purpose> | `` row, path-alphabetical. |
| Data flow, protocol, architecture rationale | `docs/architecture.md` or a `docs/<topic>.md` |
| End-user / developer setup | `README.md` |
| Cross-cutting rule every agent needs every turn (rare) | this module-root `AGENTS.md` |

**Read before editing (chain walk).** Before editing a file, read the nearest
`AGENTS.md` chain root→leaf so you know the file's recorded purpose, contracts,
and change history. Do not edit blind.

**Update after editing (closeout pass).** After changing a file, update its row
in the nearest directory `AGENTS.md`: find the file's row, update its purpose in
place; if absent, add it in path-alphabetical order. New directory → scaffold
its `AGENTS.md`. One row per file. The purpose carries a one-line summary, key
exported symbols, contracts/invariants, and `See change: <id>` history.

**Row style (caveman).** Short declarative fragments. Drop articles. Subject →
verb → object, present tense. One fact per row. Prefer concrete tokens (paths,
symbols, env vars) over prose. Keep identifiers verbatim.

**Size rule — split an over-large directory `AGENTS.md` file-based.** pi
auto-injects a directory `AGENTS.md` on every turn when cwd sits at/below it, so
an over-large directory `AGENTS.md` is not supported. Split it file-based: a row
exceeding the length threshold promotes to a per-file `<File>.AGENTS.md`
sidecar carrying that file's full detail (including every `See change:`). The
sidecar is pull-only — its name is not `AGENTS.md`, so pi never auto-injects it
— yet it stays search-indexed (`agents` doc_type). The directory `AGENTS.md`
keeps a one-line summary plus a `→ see `<File>.AGENTS.md`` pointer. Rows within
the threshold stay verbatim (lossless).

## Finding docs (READ discipline)

`kb_*` tools are faster and cheaper than raw search — they return a one-line
purpose + key exports per file, not raw bytes. **This fires on the ACTION, not
the intent** — before you `grep`/`rg` for a symbol, `cat`/read a file to learn
what it does, or chase an import, the kb call goes first. It fires **even
mid-task when you already know the file**; knowing the file does not exempt you.
When your reflex is the left column, run the right column instead:

| You're about to… | Do this FIRST instead |
|---|---|
| `grep -rn "SymbolName" src/` — find where a fn / type / const lives | `kb_search --doc-type agents "SymbolName"` — tree indexes key exports per file |
| `grep -rn "feature\|topic" src/` — how does X work / where's X handled | `kb_search "feature topic"` |
| `cat` / read a file just to learn its purpose before editing | `kb agents <path>` — one-line purpose + exports + change history |
| chase imports / callers across files | `kb_neighbors <path\|heading>` |
| read one doc section in full | `kb_get <path> <section>` |

**Fall-through (explicit):** if the kb call returns nothing relevant, `rg` /
source read is allowed — then add the missing directory `AGENTS.md` row per the
WRITE discipline. kb does NOT replace grep; it goes first.

<!-- dox-check -->
## Pull request check for `AGENTS.md` rows

Which files need a row: files in a directory that has an `AGENTS.md`. Files in the repository root need none, and files
in an existing directory without an `AGENTS.md` need none until it gets one; never add them to this file. A new source
directory gets its own `AGENTS.md`. Without the `kb_*` tools, search with `rg` and read the files directly.

`.github/workflows/dox.yml` reports on a pull request: a changed file whose row was not updated, a deleted file that still
has a row, and in `src/` also a new file without a row, a new directory without an `AGENTS.md`, and a new row that
names a missing file. It does not ask for changes to `pom.xml` rows. With `--mode warn` in the workflow it only reports, with `--mode fail` it fails the pull request.
Run it before you push: `python3 .github/scripts/check-dox.py --base origin/develop` (`origin/master` in a repository
without `develop`).

Rows still right after the change? End a commit message with an empty line and then this line:
`Dox-Unchanged: <reason>`
It counts for every unchanged row of the pull request, so read them all first.
