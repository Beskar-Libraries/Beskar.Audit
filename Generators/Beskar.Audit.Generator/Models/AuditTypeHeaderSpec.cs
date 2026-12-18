using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditTypeHeaderSpec(
   string? Namespace,
   SequenceArray<AuditTypeContainerSpec> Containers,
   string Keyword,
   string SelfTypeName,
   string HintName,
   bool IsValueType);
