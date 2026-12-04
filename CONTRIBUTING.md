# Contributing

Thanks for looking. This project is security software, so changes are held to a high bar for tests and honesty about what is and is not verified. Please read [AGENTS.md](AGENTS.md) (it applies to people as well as coding agents), [docs/DECISIONS.md](docs/DECISIONS.md) and [docs/SECURITY.md](docs/SECURITY.md) before changing application code.

## Ground rules

- Keep the separate agent adapter, the broker's own identity and the independent human admin channel. An agent must never be able to approve anything.
- No secrets in tool inputs or results, source, example config, logs, tests, issues or pull requests. Use synthetic values.
- Tests never connect to real services. Each connector has an internal override that points it at a fake; do not add a production switch that does the same.
- A new connector, route or setting needs tests for what it refuses as well as what it allows, and its documentation updated in the same change.
- A change to the portal's guards, the broker's identity checks or the container design needs an ADR in `docs/DECISIONS.md`.
- Report results as they are: record the test counts you actually saw, and say what was not run.

## Build and test

Prerequisites: Windows, the .NET SDK pinned in `global.json`, and Node 22. Nineteen integration tests also need WSL with an `Ubuntu` distribution and are skipped when it is absent.

```powershell
dotnet build PirateBrig.slnx -c Debug
powershell -ExecutionPolicy Bypass -File scripts/test.ps1
```

Run `npm ci` once in `src/PirateBrig.Portal/ui` so the script also runs the front end's tests. The Linux code paths are exercised by `tests/PirateBrig.LinuxHarness`, and the container by `docker build` and the smoke checks in `.github/workflows/ci.yml`. After changing `deploy/docker/entrypoint.sh`, also run `scripts/test-docker-stale-run.sh <image> fixed` (it uses disposable volumes and its own project name).

Package versions live in `Directory.Packages.props`; pin to the .NET 10 line and keep `packages.lock.json` files committed. Dependencies are kept few: say why a new one is needed, and note its license.

## Pull requests

Small, focused changes with a clear description. Say what changed, why, which checks you ran, and what you did not run. By contributing you agree your work is released under the [MIT license](LICENSE).

## Releases and versions

Every push to `main` is released automatically (ADR 039). `VERSION` holds `MAJOR.MINOR` and is the only version you edit: raise it in your pull request when the change adds a feature or breaks compatibility (`0.1` to `0.2`, or to `1.0`). The patch number is added by the `docker` workflow, as one more than the highest existing tag `vMAJOR.MINOR.*`, so the first push after you raise `VERSION` is `MAJOR.MINOR.0`. Do not create tags or releases by hand, and do not edit version numbers anywhere else.

The workflow builds and scans the image, publishes it as `X.Y.Z`, `X.Y`, `latest` and `sha-<commit>` to the repository's configured Docker Hub namespace (repository variables `DOCKERHUB_NAMESPACE` and `DOCKERHUB_IMAGE`, with `DOCKERHUB_USERNAME` as a variable and `DOCKERHUB_TOKEN` as a secret), and then creates the tag and the GitHub release. Without those settings it still tags and releases, and says the image was not published. Put `[skip release]` in a commit message to build and scan without releasing (for example for a documentation-only change). Nothing is published or released from pull requests or forks. `scripts/next-version.sh` shows the number the next push would get, and `scripts/test-next-version.sh` tests it.

## Base images and scanning

The Dockerfile names its base images in `ARG` defaults (Dependabot does not read those), so update them by hand when a .NET or Node patch release is out. The image build restores with `-r linux-x64` in locked mode, so it fails if a `packages.lock.json` is out of date. The `docker` workflow scans the image with Trivy and fails on a critical vulnerability that has a fix; a rebuild on the current `aspnet:10.0-noble` base normally clears one. CI also scans the history and tree for secrets with gitleaks; `.gitleaks.toml` allows only the synthetic credentials the tests use.
