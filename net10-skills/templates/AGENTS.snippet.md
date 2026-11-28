<!-- net10-skills: paste into the repository's CLAUDE.md / AGENTS.md / .github/copilot-instructions.md -->
## .NET version policy

- This repository targets **.NET 10 LTS** (`net10.0`, C# 14, SDK 10.0.1xx). Do not change `TargetFramework`,
  `LangVersion` or the SDK in `global.json` unless the task is an upgrade.
- Write C# 14 / ASP.NET Core 10 / EF Core 10 code. Do not use .NET 11 / C# 15 features
  (union types, `closed` classes, `FullJoin`, `AsyncValidationAttribute`, `Process.RunAndCaptureTextAsync`, ...).
  The `net10-guardrails` skill lists them with their .NET 10 equivalents.
- When unsure whether an API exists on .NET 10, check the reference assemblies
  (`dotnet --list-sdks`, `~/.nuget/packages/<pkg>/<ver>/lib/net10.0/*.xml`) or build, instead of guessing.
