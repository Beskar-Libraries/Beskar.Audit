using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Helpers;

public sealed record GeneratorRunResult(
   ImmutableArray<Diagnostic> GeneratorDiagnostics,
   ImmutableArray<Diagnostic> CompilationDiagnostics,
   IReadOnlyDictionary<string, string> GeneratedSources,
   GeneratorDriverRunResult DriverRunResult);
