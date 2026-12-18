using Beskar.Audit.Generator.Helpers.Diagnostics;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditAssemblyTemplateSpec(
   string EventFullTypeName,
   string Language,
   string Template,
   LocationSpec? Location = null);
