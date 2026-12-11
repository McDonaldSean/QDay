# QDay

Open-source post-quantum readiness scanner: "Find what breaks on Q-Day." It inventories
quantum-vulnerable cryptography in a cloud estate (Azure first, AWS planned) and ranks what
to migrate first. Owner: Sean McDonald.

## Rules that do not change without asking Sean

- C# on .NET 10 (not 11). Nullable enabled, warnings as errors, central package management.
- Apache-2.0 under Sean McDonald's sole copyright. Every C# file starts with this header
  (enforced by IDE0073):

  ```csharp
  // Copyright (c) Sean McDonald
  // SPDX-License-Identifier: Apache-2.0
  ```

- The scanner is strictly read-only against customer resources.
- "Azure" and "Aws" may appear in project and package names. Never state or imply
  affiliation with, or endorsement by, Microsoft or Amazon.
- `QDay.Core` has no cloud SDK dependencies. One provider package per cloud; providers
  never reference each other, and `QDay.Reporting` references only `QDay.Core`.
- `QDay.Core`, `QDay.Azure` and `QDay.Reporting` reference no OpenTelemetry package: they
  write telemetry with `System.Diagnostics`. `QDay.OpenTelemetry` is the optional link for a
  host and references only `QDay.Core` and `OpenTelemetry.Api`, so nobody who uses the
  libraries is forced to take that dependency.
- `QDay.Core`, `QDay.Azure`, `QDay.Reporting`, `QDay.OpenTelemetry` and `QDay.Cli` stay trim-
  and Native-AOT-compatible: System.Text.Json source generators only, no reflection-based
  serialization or discovery.
- Ask before adding any NuGet package that is not already in `Directory.Packages.props`.
- Automated tests never call live Azure. They replay recorded, sanitized responses under
  `tests/fixtures`. Live validation is a separate, manual step against the sandbox (see
  "Live validation sandbox").
- Nothing from a real subscription is committed: no subscription, tenant or object IDs, no
  real resource or host names, no tokens, keys or raw recordings.
- The CLI ships as one self-contained Native AOT executable and signs in with the Azure CLI
  login by default.
- Every dependency-injection configuration callback has an overload that also receives
  `IServiceProvider`, so a host can resolve a `TokenCredential` or other services there.
- Check SDK, Aspire and API details against the installed packages or current docs instead
  of guessing, and say what was verified.

## On hold until Sean says otherwise

- GitHub Actions and any other workflow automation, Dependabot config, the CLA bot.
- Packaging: NuGet packages, the dotnet tool, container images, release binaries.
- The `deploy/` folder.
- `dotnet publish` and `dotnet pack` must not be run (a local Native AOT publish check is
  still waiting for his OK).
- Pushing. All work stays local: commit on a branch, never push.

## Live validation sandbox

- The sandbox is created and removed only with the scripts in `eng/sandbox`, inside a
  resource group tagged `purpose=qday-sandbox`. Nothing else writes to Azure: the scanner
  and the tests never do.
- Cheapest SKUs only. Ask Sean before creating anything billed by the hour or with a fixed
  fee (App Service plans, Application Gateways and similar).
- Remove the sandbox when a validation session is finished.
- Raw recordings go to a git-ignored `recordings/` folder and are sanitized before any of
  it becomes a fixture.

## Commands

Run from the repository root.

- Restore tools: `dotnet tool restore`
- Build: `dotnet build QDay.slnx`
- Test: `dotnet test --solution QDay.slnx`
- Format check: `dotnet format QDay.slnx --verify-no-changes`

All four must pass with zero warnings before a change is committed.

## Layout

- `src/QDay.Core`: crypto asset and finding model, algorithm classification, scoring,
  analyzer contract, scan engine.
- `src/QDay.Azure`: Azure provider and analyzers.
- `src/QDay.Reporting`: report writers (CycloneDX CBOM, SARIF, Markdown, HTML, CSV) over
  one report model.
- `src/QDay.OpenTelemetry`: `AddQDayInstrumentation` for an OpenTelemetry tracer or meter
  provider builder.
- `src/QDay.Cli`: the `qday` command (System.CommandLine, Native AOT).
- `src/QDay.Worker`: hosted service that runs the same engine on a schedule.
- `src/QDay.ServiceDefaults`, `src/QDay.AppHost`: Aspire local orchestration.
- `samples/`: small runnable programs that show the library API, described in
  `samples/README.md`.
- `tests/`: one xUnit v3 project per source project, plus shared fixtures.
- `eng/sandbox`: scripts that create and remove the Azure validation sandbox.
- `docs/`: user-facing documentation, including `docs/scoring.md`.

## Conventions

- Small commits with clear messages.
- A namespace matches the folder its file is in (IDE0130 is an error). That includes extension
  methods for dependency injection: they live in the project's own `DependencyInjection`
  namespace, and callers add a `using` for it.
- No `using` directive that the file does not need (IDE0005 is an error).
- Code that needs the time is given a `TimeProvider`. It never reads the clock of the machine
  itself: `BannedSymbols.txt` lists `DateTime.UtcNow`, `DateTimeOffset.Now`, `Stopwatch` and the
  like, and using one is an error (RS0030). Tests set the clock with `FakeTimeProvider`.
- Every public member of `QDay.Core`, `QDay.Azure`, `QDay.Reporting` and
  `QDay.OpenTelemetry` has XML documentation (CS1591 is an error there).
- Library code awaits with `ConfigureAwait(false)` (CA2007 is an error in those four
  projects).
- Fix analyzer findings in code. Do not add `NoWarn` entries, pragmas or severity
  downgrades without asking.
