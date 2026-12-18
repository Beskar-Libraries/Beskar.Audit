namespace Beskar.Audit.Generator.Models;

internal sealed record AuditPropertySpec(
   string Name,
   string JsonName,
   string TypeFqn,
   AuditTypeKindSpec TypeKind,
   bool IsIgnored,
   bool IsScope,
   string? ExplicitScopeType,
   bool IsActor,
   bool IsTarget,
   bool IsSubject,
   string? EntityType,
   bool IsRedacted,
   byte RedactMode,
   string RedactMask,
   bool IsHashed,
   bool IsPersonalData,
   bool HasSetter);
