using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Helpers.Diagnostics;

internal readonly record struct MaybeSpec<T>(
   bool HasValue,
   T Value,
   SequenceArray<DiagnosticSpec> Diagnostics);
