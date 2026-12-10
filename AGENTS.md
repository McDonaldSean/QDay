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
- `QDay.Core`, `QDay.Azure`, `QDay.Reporting` and `QDay.Cli` stay trim- and
  Native-AOT-compatible: System.Text.Json source generators only, no reflection-based
  serialization or discovery.
- Ask before adding any NuGet package that is not already in `Directory.Packages.props`.
- Tests never call live Azure. They use fixtures under `tests/fixtures` and `QDay.MockAzure`.
- Check SDK, Aspire and API details against the installed packages or current docs instead
  of guessing, and say what was verified.

## On hold until Sean says otherwise

- GitHub Actions and any other workflow automation, Dependabot config, the CLA bot.
- Packaging: NuGet packages, the dotnet tool, container images, release binaries.
- The `deploy/` folder.
- `dotnet publish` and `dotnet pack` must not be run (a local Native AOT publish check is
  still waiting for his OK).
- Pushing. All work stays local: commit on a branch, never push.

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
- `src/QDay.Cli`: the `qday` command (System.CommandLine, Native AOT).
- `src/QDay.Worker`: hosted service that runs the same engine on a schedule.
- `src/QDay.ServiceDefaults`, `src/QDay.AppHost`: Aspire local orchestration.
- `src/QDay.MockAzure`: mock server replaying recorded ARM, Resource Graph and Key Vault
  responses.
- `tests/`: one xUnit v3 project per source project, plus shared fixtures.

## Conventions

- Small commits with clear messages.
- Every public member of `QDay.Core`, `QDay.Azure` and `QDay.Reporting` has XML
  documentation (CS1591 is an error there).
- Library code awaits with `ConfigureAwait(false)` (CA2007 is an error in those three
  projects).
- Fix analyzer findings in code. Do not add `NoWarn` entries, pragmas or severity
  downgrades without asking.
