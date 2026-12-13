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
that is not a draft, and also builds `qday` with Native AOT on Linux and on Windows and packs the release
archives (see Releases).

## Layout

| Path | What is in it |
| --- | --- |
| `src/QDay.Core` | Crypto asset and finding model, algorithm classification, scoring, analyzer contract, scan engine. |
| `src/QDay.Azure` | The Azure provider and its analyzers. |
| `src/QDay.Reporting` | Report writers (CycloneDX CBOM, SARIF, Markdown, HTML, CSV) over one report model. |
| `src/QDay.OpenTelemetry` | `AddQDayInstrumentation` for an OpenTelemetry tracer or meter provider builder. |
| `src/QDay.Cli` | The `qday` command (System.CommandLine, Native AOT). |
| `samples/` | Small runnable programs that show the library API, described in `samples/README.md`. |
| `deploy/` | `QDay.ScanJob`, a run-once scan job that writes the reports to blob storage, and `QDay.AppHost`, its Aspire app model, both described in `deploy/README.md`. They are not packed and not Native AOT. |
| `tests/` | One xUnit v3 project per source project. |
| `docs/` | User-facing documentation, including `docs/scoring.md`. |
| `.github/workflows` | `pr.yml` checks pull requests, `official.yml` builds `main` and publishes releases, `build.yml` holds the steps both share. Merging into `main` requires one check, `All checks passed` from `pr.yml`, which passes only when every build job passed. |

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
The Application Gateway analyzer is checked against a gateway that has an uploaded listener
certificate. Use a Standard_v2 gateway: a Basic gateway did not provision in our test.
Anything saved from such a run stays out of the repository.

## Branches

`main` is the only branch that stays, and it changes only through a pull request. Work happens
on a short branch that is deleted when its pull request is merged.

- Name the branch `<kind>/<short-name>`, in lowercase with hyphens, for example
  `fix/ec-curve-name`.
- The kinds are `feature`, `fix`, `docs` and `build`. `build` covers the build, packaging and
  versions.
- A release is a tag, such as `v0.1.5`, not a branch. The Official build workflow creates it.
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

Every commit has its own version, so nothing has to be bumped by hand before a release.
[`version.json`](version.json) holds the first two numbers, `0.1`, and Nerdbank.GitVersioning
adds the third during the build: the number of commits since those two numbers last changed.

- A build of `main` has a version such as `0.1.5`. A build of any other branch has the commit
  added to it, such as `0.1.5-g1a2b3c4d5e`, so it is never mistaken for a release.
- A major version of 0 means that QDay is still in development and that anything may change.
  A change that breaks code that uses QDay moves the second number: `0.1` becomes `0.2`.
- `1.0` comes when the public API is settled.

## Releases

Only maintainers publish a release. The packages go to nuget.org from the Official build workflow,
with Trusted Publishing: nuget.org trusts `official.yml` in the `release` environment of this
repository, so there is no API key to store or to steal.

A merge to `main` builds, tests and packs, but publishes nothing. To release what is on
`main`:

1. On the Actions tab, open Official build and choose "Run workflow" on `main`. Only people
   with write access to the repository see the button.
2. The workflow builds, tests and packs, then waits for approval in the `release`
   environment. Before approving, look at the packages the run kept. A version published on
   nuget.org can be hidden but never removed or published again.
3. After approval it publishes the packages, then creates the tag, such as `v0.1.5`, and a
   GitHub release whose notes list the pull requests merged since the last release.

What a release carries, besides the packages on nuget.org: the `qday` command as a self-contained Native AOT
executable for Linux x64 and for Windows x64. Each is an archive (`qday-<version>-linux-x64.tar.gz` with the
executable bit set, `qday-<version>-win-x64.zip`) that holds the executable and the license, and each has a
`.sha256` file. Native AOT cannot cross-compile, so the `cli` job of `build.yml` builds on a Linux and a
Windows runner, and every pull request makes the same archives. The version in their names is the version of the
packages. Before it pushes anything to nuget.org, the Official build checks that exactly these four files exist
for the version it is about to release, and that the checksums match. The debug symbol files are not attached.

The release notes on nuget.org are a link to that GitHub release: each package links to the tag of
its own version. The titles of the pull requests are the release notes, so write them for a reader
of the release.

Nobody creates a release tag by hand. Every tag matches a version on nuget.org.
