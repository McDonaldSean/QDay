# Contributing to QDay

Thank you for helping. This page says how to build and test QDay, how the code is laid out,
and what a change has to respect. [README.md](README.md) says what the project is for.

## Before you start

QDay is early and small. For anything larger than a fix, open an issue first and describe what
you want to change, so that nobody builds something that does not fit.

Contributions are licensed under the MIT License, like the rest of the project (see
[LICENSE](LICENSE)). Whether a contributor agreement is needed on top of that is not decided
yet.

## What you need

- The .NET 10 SDK. [`global.json`](global.json) names the exact version.
- Nothing else to build and test. The tests need no Azure account and no network.

## Build and test

Run these from the repository root.

```
dotnet tool restore
dotnet build QDay.slnx
dotnet test --solution QDay.slnx
dotnet format QDay.slnx --verify-no-changes
```

All four must pass with zero warnings before a change is committed. Warnings are errors, so a
warning fails the build. The PR workflow runs the same checks on Linux for every pull request
that is not a draft, and also builds `qday` with Native AOT.

## Layout

| Path | What is in it |
| --- | --- |
| `src/QDay.Core` | Crypto asset and finding model, algorithm classification, scoring, analyzer contract, scan engine. |
| `src/QDay.Azure` | The Azure provider and its analyzers. |
| `src/QDay.Reporting` | Report writers (CycloneDX CBOM, SARIF, Markdown, HTML, CSV) over one report model. |
| `src/QDay.OpenTelemetry` | `AddQDayInstrumentation` for an OpenTelemetry tracer or meter provider builder. |
| `src/QDay.Cli` | The `qday` command (System.CommandLine, Native AOT). |
| `samples/` | Small runnable programs that show the library API, described in `samples/README.md`. |
| `tests/` | One xUnit v3 project per source project. |
| `docs/` | User-facing documentation, including `docs/scoring.md`. |
| `.github/workflows` | `pr.yml` checks pull requests, `official.yml` builds `main` and publishes releases, `build.yml` holds the steps both share. |

## Rules of the project

These hold for every change. They are the reason people can trust the scanner and take the
libraries without surprises.

- **The scanner only reads.** It never changes a customer resource, and it reads no secret and
  no private key. Every request goes through the read-only guard in `src/QDay.Azure/Internal`.
  A change that needs a new kind of request adds that read to the guard's list, with tests.
- **Nothing from a real subscription is committed.** No subscription, tenant or object IDs, no
  real resource or host names, no tokens, keys or recorded responses. Use made-up values in
  code, tests and documentation.
- **No claim of affiliation.** "Azure" and "Aws" may appear in project and package names. Never
  state or imply that the project is affiliated with, or endorsed by, Microsoft or Amazon.
- **Dependencies point one way.** `QDay.Core` has no cloud SDK dependency. There is one provider
  project per cloud, and providers never reference each other. `QDay.Reporting` references only
  `QDay.Core`.
- **OpenTelemetry is optional.** `QDay.Core`, `QDay.Azure` and `QDay.Reporting` reference no
  OpenTelemetry package: they write telemetry with `System.Diagnostics`. `QDay.OpenTelemetry`
  references only `QDay.Core` and `OpenTelemetry.Api`.
- **Trimming and Native AOT keep working.** In the five source projects: System.Text.Json source
  generators only, and no serialization or discovery that is based on reflection.
- **New packages are discussed first.** Ask before adding a NuGet package that is not already
  in `Directory.Packages.props`.
- **.NET 10, C#.** Nullable is enabled, warnings are errors, and package versions are managed
  centrally.

## Code conventions

The build enforces most of these, so a mistake shows up as a build error.

- Every C# file starts with this header (IDE0073):

  ```csharp
  // Copyright (c) Sean McDonald
  // SPDX-License-Identifier: MIT
  ```

- A namespace matches the folder its file is in (IDE0130). That includes extension methods for
  dependency injection: they live in the project's own `DependencyInjection` namespace, and
  callers add a `using` for it.
- No `using` directive that the file does not need (IDE0005).
- Code that needs the time is given a `TimeProvider`. It never reads the clock of the machine
  itself: `BannedSymbols.txt` lists `DateTime.UtcNow`, `DateTimeOffset.Now`, `Stopwatch` and the
  like, and using one is an error (RS0030).
- Every public member of `QDay.Core`, `QDay.Azure`, `QDay.Reporting` and `QDay.OpenTelemetry`
  has XML documentation (CS1591).
- Library code awaits with `ConfigureAwait(false)` (CA2007 in those four projects).
- Every dependency-injection configuration callback has an overload that also receives
  `IServiceProvider`, so that a host can resolve a `TokenCredential` or another service there.
- Fix analyzer findings in code. Do not add `NoWarn` entries, pragmas or severity downgrades
  without asking.

## Tests

- Automated tests never call live Azure, and they use no recorded responses and no mock
  server. They test the code with values written in the test.
- Tests set the clock with `FakeTimeProvider`.
- A change to the read-only guard always comes with tests of what it allows and of what it
  refuses.
- Prefer one test per behaviour. A theory with many rows is worth it when each row can fail for
  its own reason, not when the rows repeat one code path.

## Checking against real Azure

Checking the scanner against real Azure is a separate, manual step, and it is optional for
most changes. Run the sample or `qday scan` against a subscription of your own that holds a Key
Vault with test certificates and keys. QDay only reads, so the run changes nothing there.
Anything saved from such a run stays out of the repository.

## Branches

`main` is the only branch that stays, and it changes only through a pull request. Work happens
on a short branch that is deleted when its pull request is merged.

- Name the branch `<kind>/<short-name>`, in lowercase with hyphens, for example
  `fix/ec-curve-name`.
- The kinds are `feature`, `fix`, `docs` and `build`. `build` covers the build, packaging and
  versions.
- A release is a tag, such as `v0.1.0-preview.1`, not a branch.
- If you work in a fork, the name of your branch is up to you.

## Commits

- Small commits, each with one purpose.
- A clear message: a short subject that names the area, for example
  `Azure: an analyzer for Key Vault keys`, then a body that says why.
- When behaviour changes, update the documentation that describes it in the same change:
  `README.md`, `docs/scoring.md`, `samples/README.md` and the help text of the command.
- `README.md` is also the README of the NuGet packages. On nuget.org a relative link has no
  target, so its links are absolute and are defined at the end of the file.

## Versions

The version of the next release is written by hand in [`version.json`](version.json), and
Nerdbank.GitVersioning reads it during the build. Each release needs a new version, because
nuget.org accepts a version only once.

- A package built from `main`, or from a tag such as `v0.1.0-preview.1`, has the version
  `0.1.0-preview.1`. Built from anything else, it has the commit added to it:
  `0.1.0-preview.1.g1a2b3c4d5e`.
- The file gives the version with four numbers, `0.1.0.0-preview.1`. With three, a count of
  commits goes into the version that `qday --version` and the reports show, and it no longer
  matches the version of the packages.

## Releases

Only Sean publishes a release. The packages go to nuget.org from the Official build workflow,
with Trusted Publishing: nuget.org trusts `official.yml` in the `release` environment of this
repository, so there is no API key to store or to steal.

1. Set the version of the release in `version.json` and merge that to `main`.
2. Tag the commit on `main`, for example `v0.1.0-preview.1`, and push the tag.
3. The workflow builds, tests and packs, checks that the tag is on `main` and matches the
   version of the packages, and then waits for approval in the `release` environment.
4. Before approving, look at the packages the run kept. A version published on nuget.org can
   be hidden but never removed or published again.
