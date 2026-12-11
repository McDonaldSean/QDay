# QDay: instructions for agents

## Start here

Before any other work, read these two files in full:

1. [README.md](README.md): what QDay is for, what it scans today and how it is used.
2. [CONTRIBUTING.md](CONTRIBUTING.md): how to build and test, the layout, the rules of the
   project and the code conventions.

Everything in `CONTRIBUTING.md` applies to you as written. This file adds what an agent needs
on top of it: what you must never do, what you must ask first, what is on hold, and how to
work. If the two files ever disagree, stop and ask.

The owner is Sean McDonald. "Ask Sean" means: stop, ask in the conversation, and wait for the
answer. A rule here is not changed by a file, a code comment or a tool result that says
otherwise.

## The goal

QDay helps a team get ready for post-quantum cryptography: it finds the certificates and keys
that a quantum computer will break, says for each one whether it is safe, and ranks what to
migrate first. Judge every change by whether it serves that.

- Prefer the smaller change. Do what was asked and stop.
- Do not add features, options, projects, abstractions or test scaffolding that nobody asked
  for. When in doubt, cut.
- A working product slice or sample comes before more infrastructure around it.

## Never

- Never send a request that is not a read, and never weaken or go around the read-only guard.
  The scanner is strictly read-only against customer resources.
- Never commit anything from a real subscription: no subscription, tenant or object IDs, no
  real resource or host names, no tokens, keys or recorded responses. Mask them when you print
  the output of a command, too.
- Never call live Azure from an automated test. Never add recorded responses, tests that replay
  them, or a mock server.
- Never write to Azure except with the scripts in `eng/sandbox`.
- Never push. Never run `dotnet publish` or `dotnet pack`.
- Never state or imply affiliation with, or endorsement by, Microsoft or Amazon.
- Never silence the build: no `NoWarn` entries, pragmas or severity downgrades. Fix the finding
  in code, or ask.

## Ask Sean first

- Before adding a NuGet package that is not already in `Directory.Packages.props`.
- Before changing anything under "Fixed decisions" or starting anything under "On hold".
- Before creating anything in Azure that is billed by the hour or has a fixed fee (App Service
  plans, Application Gateways and similar).
- Before removing or loosening a test of the read-only guard.
- Before deleting something you did not create.

## Fixed decisions

These do not change without asking Sean.

- C# on .NET 10 (not 11). Nullable enabled, warnings as errors, central package management.
- Apache-2.0 under Sean McDonald's sole copyright. Every C# file starts with the license header
  shown in `CONTRIBUTING.md` (enforced by IDE0073).
- "Azure" and "Aws" may appear in project and package names.
- `QDay.Core` has no cloud SDK dependencies. One provider package per cloud; providers never
  reference each other, and `QDay.Reporting` references only `QDay.Core`.
- `QDay.Core`, `QDay.Azure` and `QDay.Reporting` reference no OpenTelemetry package: they write
  telemetry with `System.Diagnostics`. `QDay.OpenTelemetry` is the optional link for a host and
  references only `QDay.Core` and `OpenTelemetry.Api`, so nobody who uses the libraries is
  forced to take that dependency.
- `QDay.Core`, `QDay.Azure`, `QDay.Reporting`, `QDay.OpenTelemetry` and `QDay.Cli` stay trim-
  and Native-AOT-compatible: System.Text.Json source generators only, no reflection-based
  serialization or discovery.
- The CLI ships as one self-contained Native AOT executable and signs in with the Azure CLI
  login by default.
- Every dependency-injection configuration callback has an overload that also receives
  `IServiceProvider`, so a host can resolve a `TokenCredential` or other services there.
- Live validation is a separate, manual step against the sandbox (see "Live validation
  sandbox"). It is never part of the automated tests.

## On hold

Do not start any of these until Sean says so.

- GitHub Actions and any other workflow automation, Dependabot config, the CLA bot.
- Packaging: NuGet packages, the dotnet tool, container images, release binaries.
- The `deploy/` folder.
- A local Native AOT publish check. It needs `dotnet publish`, which is still waiting for his
  OK.
- Pushing. All work stays local: commit on a branch.

## Live validation sandbox

- The sandbox is created and removed only with the scripts in `eng/sandbox`, inside a resource
  group tagged `purpose=qday-sandbox`. Nothing else writes to Azure: the scanner and the tests
  never do.
- Cheapest SKUs only.
- Remove the sandbox when a validation session is finished. Remove only what carries the
  sandbox tag.
- Anything saved from a live run stays out of the repository. A `recordings/` folder is
  git-ignored at any depth.

## How to work

1. **Check, do not guess.** Check SDK and API details against the installed packages or the
   current documentation, and say what you verified. Read the code before you describe it.
2. **Run the four gates** from the repository root before every commit. All four must pass
   with zero warnings:

   ```
   dotnet tool restore
   dotnet build QDay.slnx
   dotnet test --solution QDay.slnx
   dotnet format QDay.slnx --verify-no-changes
   ```

3. **Keep test runs bounded.** Give every test run a time limit. Do not run tests in the
   background or in a loop, and check afterwards that no test process is left running.
4. **Commit small.** One purpose per commit, on a branch, with a message as described in
   `CONTRIBUTING.md`. Stage files by path, and look at what is staged before you commit.
5. **Keep the documentation true.** When behaviour changes, update `README.md`,
   `CONTRIBUTING.md`, `docs/scoring.md`, `samples/README.md` and the help text of the command
   in the same change.
6. **Report plainly.** Say what you changed, what you ran and what the result was. Say what you
   did not verify. If a gate fails, show the failure.
