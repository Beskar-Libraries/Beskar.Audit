using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Helpers.Diagnostics;

internal readonly record struct DiagnosticSpec(
   string DiagnosticId,
   SequenceArray<string> Arguments,
   LocationSpec? Location = null);
