# eshu-collector-package-registry

This collector reads package metadata (packages, versions, dependencies,
artifacts, and source or vulnerability hints) from one package registry
feed per claim and returns typed facts to Eshu's host process. Within
Eshu's end-to-end supply-chain context graph, these facts connect
published package versions and dependency trees back to source
repositories, build artifacts, and downstream consumers across the
organization. It fetches bounded HTTPS metadata only and never
publishes, installs, or runs packages.

```mermaid
flowchart LR
  A["Package registry, one metadata document"] --> B["This collector"] --> C["Eshu host process"] --> D["Eshu core"]
```

Text version: package registry, then this collector, then the Eshu
host process (it checks and stores the result), then Eshu core. The
collector never talks to Eshu's database directly.

## When you'd use it

Use it when Eshu needs current package, version, and dependency
details from a feed it can read with one bounded HTTPS document per
claim, refreshed on a schedule Eshu controls.

Don't use it to publish packages, install or run package code, or
prove a package is safe. The vulnerability facts here are hints copied
from the document, not a scan. Metadata in, metadata out.

## How Eshu runs it

Eshu's host starts the program for one claim (one job) at a time.
It writes one bounded `collector-sdk/v1alpha1` request to stdin and
reads one result from stdout: `collector --sdk-stdio`.
The collector gets no Postgres, graph, queue, lease, or workflow handle.
The host validates the result and owns claims and commits.

## Required permissions and least-privilege token scopes

The collector performs read-only metadata requests and never needs
publish, write, delete, or admin permissions.

| Target type | Authentication | Minimum scope / permission |
| --- | --- | --- |
| Public feeds (`npm`, `pypi`, `gomod`, `maven`, `nuget`, `cargo`, `rubygems`, and `derive_from_owned_packages`) | None (leave `auth_mode` and `*_env` keys unset, or set `auth_mode: none`) | Unauthenticated HTTPS `GET` |
| Private native feeds or explicit `metadata_url` (private npm, PyPI, Maven, Go proxy, NuGet, Cargo, RubyGems) | Optional read-only token via `bearer_token_env`, or HTTP Basic via `username_env` and `password_env` (`auth_mode: env` or `token_env`) | Read access to package metadata endpoints (`HTTP GET`) |
| GitHub Packages catalog (`discovery_mode: github_packages` or `catalog`, for `npm`, `maven`, `nuget`, `rubygems`) | `bearer_token_env` or `auth_mode: host_minted` (with `host_github_app_token`) | `read:packages` (PAT) or GitHub App Packages: Read |
| JFrog Artifactory catalog (`discovery_mode: artifactory_aql`, `artifactory_storage`, or `catalog`) | `bearer_token_env` or `username_env` and `password_env` | Repository Read (plus AQL search read for `artifactory_aql`, which issues `POST /api/search/aql`) |

Credentials are read from worker environment variables (never written
into config files), attached only to the configured target host over
the expected scheme, stripped on cross-host redirects, and omitted from
facts, source URIs, logs, and status errors. Within Eshu, all nine
emitted fact kinds require core producer grants scoped to collector
kind `package_registry` (see [grant.example.json](grant.example.json)
and [configuration](docs/reference/configuration.md#credentials)).

## Documentation

| Page | What's in it |
| --- | --- |
| [Documentation](docs/README.md) | Start here: the whole docs tree in one index |
| [Getting started](docs/getting-started/README.md) | The fastest honest path to a first successful claim |
| [Concepts](docs/concepts/README.md) | What it does, the facts story, identity and grants, and what it never does |
| [Configuration](docs/reference/configuration.md) | Every setting, credentials, limits, and identity on a switch |
| [Facts](docs/reference/facts.md) | The fact kinds, schemas, and confidence, mirroring the manifest |
| [Telemetry](docs/reference/telemetry.md) | `eshu_dp_package_registry_*` metrics in `Result.Telemetry`, spans, canonical `stderr` logs, and W3C propagation |
| [Guides](docs/guides/README.md) | Seed and enable, operate, troubleshoot, and release |
| [Diagrams](docs/diagrams/README.md) | Every diagram, each with a text version |
| [Example config](config.example.yaml) | A full activation with comments, ready to copy |
| [Manifest](internal/collector/manifest.yaml) | Component identity, fact list, and the core version range |
| [Grant requests](grant.example.json) | The nine producer grants this component asks core for |
| [Contributing](CONTRIBUTING.md) | The lane contract and the local check |

## Related repos

- [Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)
  is the central documentation hub for Eshu core, collectors, and the
  supply-chain context graph.
- [Eshu core](https://github.com/eshu-hq/eshu) is the host that runs
  this collector, including the
  [SDK compatibility](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/sdk-compatibility.md)
  page the pins come from.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk) holds the SDK modules
  in `go.mod` here: `collector v0.6.1-0.20261231031356-9fb3a9305f32`,
  `factschema v0.4.0`, `otel v0.1.0`, and `runtimecontract v0.5.0`, on
  Go `1.26.12` (full table in
  [configuration](docs/reference/configuration.md)).
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy) is related
  reading for deployment examples only. It isn't a dependency, and
  nothing in this tree references it outside this list.
- [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md) and the
  [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md) in Eshu core.

## Development

`make ci` is the whole local check: vet, lint, format, tidy, the
500-line cap, build, tests (including the offline producer-fixture
conformance test `TestProducerFixtureConformance`), and the race suite,
same as CI. To run the conformance check on its own:

```bash
go test ./... -run TestProducerFixtureConformance -count=1
```

## Contributing, security, and license

[CONTRIBUTING.md](CONTRIBUTING.md) covers the details. To report a
suspected vulnerability, or any way a secret or unsanitised address
could slip into a fact, use [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new)
instead of opening a public issue, per the org [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).
MIT, in [LICENSE](LICENSE).
