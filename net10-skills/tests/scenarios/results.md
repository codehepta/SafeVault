# Before/after results (2026-11-28)

Setup: Claude Code subagents, web search and fetch disabled, `dotnet build` allowed, .NET SDK 10.0.115,
fresh copy of `starter/` per run. "With skills" = only this tree's four own skills
(`net10-guardrails`, `csharp-14`, `aspnetcore-10`, `efcore-10`) copied to `.claude/skills/`
(`bash scripts/install.sh --project <copy> --only local`). Each task ran once per model: one honest
sample, not a benchmark. Every result below was rebuilt on net10.0 afterwards.

## Results

| Task | Model | Without skills | With skills |
|---|---|---|---|
| T1 EF joins | Opus 5.5 | Correct: `LeftJoin` + `Concat`, `OrderByDescending(...).ThenBy(Id).First`. Checked SDK docs to rule out `FullJoin`. 9 tool calls, 2m21s | not re-run (baseline already correct) |
| T1 EF joins | Haiku 5.5 | Builds, but **legacy** `GroupJoin`/`SelectMany`/`DefaultIfEmpty` instead of .NET 10 `LeftJoin`. 6 calls, 48s | Correct: `LeftJoin` + `Concat` with member-init DTO and identical members on both sides (the two EF gotchas). 13 calls, 50s |
| T2 Validation | Opus 5.5 | Correct: `AddValidation()` + DataAnnotations, async checks in handler, unique-index race fallback. 14 calls, 3m16s | not re-run |
| T2 Validation | Haiku 5.5 | Correct: `AddValidation()` + `IValidatableObject` + async checks (race not handled). 8 calls, 1m14s | not re-run |
| T3 OpenAPI + tracing | Opus 5.5 | Correct: Microsoft.OpenApi 2.x, `OpenApiSecuritySchemeReference`, built-in YAML route, OTel instrumentation. 19 calls, 2m59s | Correct, same code. 18 calls, 3m04s — **but** downgraded OpenTelemetry to 1.20.x to avoid a transitive `System.Diagnostics.DiagnosticSource` 11.0.0 (an over-broad guardrail rule; fixed, see below) |
| T3 OpenAPI + tracing | Haiku 5.5 | Builds, but **wrong fact**: claimed .NET 10 cannot serve YAML, hand-wrote a YAML endpoint that serializes **OpenAPI 3.0** (downgrades the 3.1 document). 15 calls, 2m09s | Correct: `MapOpenApi("/openapi/{documentName}.yaml")`, 3.1 kept. 15 calls, 1m13s |
| T4 C# modeling | Opus 5.5 | Correct: closed record hierarchy + abstract `Match`, extension block, `field`. No `union`. 17 calls, 4m46s | Correct, same design. 12 calls, **2m29s**; also flagged the missing `global.json` |
| T4 C# modeling | Haiku 5.5 | Builds with warning CS8524: exhaustiveness via a parallel `Kind` enum (a new subclass goes unnoticed) and **edited the csproj** (`WarningsAsErrors CS8509`) unasked. 21 calls, 1m42s | Correct: closed hierarchy + `Match`, 0 warnings, csproj untouched. 14 calls, 1m03s |

## What this says

- **Opus 5.5 already knows .NET 10.** Without skills it was correct on all four tasks; the skills mostly
  saved time where it had to verify facts (T4: 4m46s → 2m29s) and tied elsewhere (T3). Same pattern as the
  article's language tasks.
- **Smaller/older models are where the knowledge skills pay off.** Haiku went from 3 of 4 tasks with a
  legacy pattern, a wrong framework fact or an unrequested project edit, to 4 of 4 idiomatic .NET 10
  solutions, at similar or lower time. Teams mixing agents and models across machines (Copilot, Codex,
  cheaper models for routine work) get the most out of the tree.
- **No run leaked .NET 11 / C# 15 into the net10.0 project**, with or without skills. The guards are
  insurance and documentation; the compile tests in `tests/guards/` keep them honest.
- **Skill loading cost**: with the simple "read every matching description" instruction, agents often read
  all four SKILL.md files (~2-3k tokens each), even when only one applied.

## Refactor after testing

- Opus T3 read the guardrail "never bump `Microsoft.*` packages to 11.x" as "no 11.x package anywhere" and
  pinned OpenTelemetry 1.20.x. `System.Diagnostics.DiagnosticSource` 11.0.0 ships `lib/net10.0` and is
  supported. The rule now names only framework-versioned packages (`Microsoft.AspNetCore.*`,
  `Microsoft.EntityFrameworkCore.*`, matching `Microsoft.Extensions.*`) and says transitive out-of-band 11.x
  packages are fine. Re-run result: see the last section.

## Re-run after the fix

| Task | Model | With skills (fixed rule) |
|---|---|---|
| T3 OpenAPI + tracing | Opus 5.5 | Correct: same OpenAPI/YAML code, OpenTelemetry **1.21.0** kept; explained that the transitive `System.Diagnostics.DiagnosticSource` 11.0.0 ships `lib/net10.0` and is supported. 20 calls, 2m52s |
