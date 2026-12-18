using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditAssemblyLocalizationSpec(
   string DefaultLanguage,
   bool Strict,
   SequenceArray<string> DeclaredLanguages,
   SequenceArray<AuditAssemblyTemplateSpec> AssemblyTemplates);
