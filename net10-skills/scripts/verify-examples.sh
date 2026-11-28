#!/usr/bin/env bash
# Compile-check the tree's own knowledge skills against the installed .NET 10 SDK.
#
#  1. every plugins/*/skills/*/examples/*.cs must build on net10.0 with zero warnings
#  2. every tests/guards/*.cs (.NET 11-only code) must FAIL to build on net10.0 with the
#     diagnostic named in its first line:  // expect: CS1061
#  3. every tests/runtime/*/ console project must run and exit 0 (runtime claims, e.g. EF translation)
#
#   bash scripts/verify-examples.sh            # needs the .NET 10 SDK and nuget.org access
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/net10-verify.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

dotnet --list-sdks | grep -q '^10\.' || { echo "error: .NET 10 SDK not found"; exit 1; }

write_project() {  # $1 = dir
  cat >"$1/Verify.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <OutputType>Library</OutputType>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <GenerateDocumentationFile>false</GenerateDocumentationFile>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.OpenApi" Version="10.0.*" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.Sqlite" Version="10.0.*" />
  </ItemGroup>
</Project>
EOF
}

fail=0

echo "== examples (must build)"
shopt -s nullglob
for dir in "$ROOT"/plugins/*/skills/*/examples; do
  skill="$(basename "$(dirname "$dir")")"
  files=("$dir"/*.cs)
  [[ ${#files[@]} -eq 0 ]] && continue
  proj="$WORK/examples-$skill"; mkdir -p "$proj"; write_project "$proj"; cp "${files[@]}" "$proj/"
  if out="$(dotnet build "$proj" -nologo -v q 2>&1)"; then
    echo "  ok    $skill (${#files[@]} files)"
  else
    echo "  FAIL  $skill"; echo "$out" | grep -E 'error|warning' | sed 's/^/        /' | head -20; fail=1
  fi
done

echo "== guards (must NOT build on net10.0)"
for guard in "$ROOT"/tests/guards/*.cs; do
  name="$(basename "$guard" .cs)"
  expect="$(sed -n '1s#^// expect: *##p' "$guard")"
  proj="$WORK/guard-$name"; mkdir -p "$proj"; write_project "$proj"; cp "$guard" "$proj/"
  if out="$(dotnet build "$proj" -nologo -v q 2>&1)"; then
    echo "  FAIL  $name built on net10.0 (the guard is wrong or the API exists on .NET 10)"; fail=1
  elif [[ -n "$expect" ]] && ! grep -q "$expect" <<<"$out"; then
    echo "  FAIL  $name failed, but without $expect:"; echo "$out" | grep -E 'error' | sed 's/^/        /' | head -5; fail=1
  else
    echo "  ok    $name ($expect)"
  fi
done

echo "== runtime checks (must exit 0)"
for proj in "$ROOT"/tests/runtime/*/*.csproj; do
  name="$(basename "$(dirname "$proj")")"
  if out="$(dotnet run --project "$proj" -nologo 2>&1)"; then
    echo "  ok    $name ($(grep -c '^ok' <<<"$out") checks)"
  else
    echo "  FAIL  $name"; grep -E '^FAIL|error' <<<"$out" | sed 's/^/        /' | head -10; fail=1
  fi
done

exit $fail
