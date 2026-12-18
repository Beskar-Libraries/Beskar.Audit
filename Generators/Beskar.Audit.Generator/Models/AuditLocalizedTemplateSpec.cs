using Beskar.Audit.Generator.Helpers.Diagnostics;

namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditLocalizedTemplateSpec(
   string Language,
   string Template,
   LocationSpec? Location = null);
