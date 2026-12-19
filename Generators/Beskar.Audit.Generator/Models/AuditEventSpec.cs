using Beskar.Audit.Generator.Helpers.Diagnostics;
using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditEventSpec(
   AuditTypeHeaderSpec Header,
   string FullTypeName,
   string Code,
   int Version,
   string Category,
   byte Severity,
   string? Template,
   string? DefaultLanguage,
   string? DefaultScopeType,
   bool HasPositionalConstructor,
   bool HasUnsatisfiedRequiredMembers,
   SequenceArray<string> ConstructorParameterNames,
   SequenceArray<AuditConstructorParameterSpec> ConstructorParameters,
   bool IsPubliclyAccessible,
   SequenceArray<AuditLocalizedTemplateSpec> TypeTemplates,
   SequenceArray<AuditPropertySpec> Properties,
   LocationSpec? TypeLocation = null);
