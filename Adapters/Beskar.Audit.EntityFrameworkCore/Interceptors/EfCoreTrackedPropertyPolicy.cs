using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

internal readonly record struct EfCoreTrackedPropertyPolicy(
   string JsonPropertyName,
   bool Ignore,
   bool IsRedacted,
   AuditRedactionMode RedactMode,
   string RedactMask,
   bool IsHashed,
   bool IsPersonalData);
