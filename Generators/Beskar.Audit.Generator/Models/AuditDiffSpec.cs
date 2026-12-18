using Beskar.Audit.Generator.Helpers.Diagnostics;
using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditDiffSpec(
   AuditTypeHeaderSpec Header,
   string Code,
   int Version,
   string Category,
   byte Severity,
   string? DefaultScopeType,
   SequenceArray<AuditPropertySpec> Properties,
   LocationSpec? TypeLocation = null);
