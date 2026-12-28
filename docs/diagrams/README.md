# Diagrams

Every diagram for this collector lives on this page, so there's one
place to keep them honest. Other pages link here instead of copying
the picture.

## System context

How a source system, this collector, the Eshu host, and Eshu core
fit together. The collector only talks to its source and to the
host over stdin/stdout.

```mermaid
flowchart LR
  A["Package registry, one metadata document"] --> B["This collector"] --> C["Eshu host process"] --> D["Eshu core"]
```

Text version: package registry, then this collector, then the Eshu
host process (checks and stores the result), then Eshu core.

## Claim lifecycle

What happens to one claim, from the host sending it on stdin to the
host committing the result or recording a failure class. The
collector checks config and credentials before any provider call.

```mermaid
sequenceDiagram
  participant H as Eshu host
  participant C as This collector
  participant R as Package registry
  H->>C: one claim on stdin
  C->>C: find or derive the target for the claim scope
  C->>R: fetch one bounded metadata document over HTTPS
  R-->>C: document
  C->>C: parse, sanitise addresses, build facts
  C-->>H: one result on stdout
  H->>H: validate and commit, or record the failure class
```

Text version: the host sends a claim, the collector finds (or derives
across npm, pypi, gomod, maven, nuget, composer, rubygems, and cargo)
the target, fetches one document, parses it, and returns facts for the
host to validate and commit. Composer has no native adapter and
resolves to a partial result with an unsupported_metadata_source
warning.

## Auth and permissions

How credentials reach private registries and catalogs without entering facts or logs.

```mermaid
flowchart LR
  ENV["bearer_token_env / basic env / host_minted"] --> C["This collector (read-only)"]
  C -->|"GET metadata (or Artifactory AQL POST)"| REG["Package registry / catalog"]
  REG -->|"metadata document"| C
  C -->|"facts (no secrets)"| H["Eshu host (producer grants)"]
```

Text version: public feeds are unauthenticated `GET` requests. Private feeds, GitHub Packages (`read:packages` / Packages: Read), and JFrog Artifactory (Repository Read) pass tokens by environment reference or `host_minted` App token, attached only to the configured origin and stripped on cross-host redirects. The host accepts the 9 emitted fact kinds only with core producer grants (`grant.example.json`).
