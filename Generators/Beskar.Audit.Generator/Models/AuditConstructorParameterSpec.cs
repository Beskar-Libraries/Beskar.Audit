namespace Beskar.Audit.Generator.Models;

internal readonly record struct AuditConstructorParameterSpec(
   string Name,
   string TypeFqn,
   string SimpleTypeName,
   bool HasDefaultValue,
   string? DefaultLiteral,
   bool IsScopeParameter,
   bool TypeIsPublic);
