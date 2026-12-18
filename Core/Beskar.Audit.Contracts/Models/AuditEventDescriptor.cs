using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Compile-time metadata descriptor describing a source-generated audit event schema.
/// </summary>
public sealed record AuditEventDescriptor(
   string EventCode,
   int Version,
   string Category,
   AuditSeverity DefaultSeverity,
   string? ScopeType,
   string? Template,
   bool HasPersonalData,
   bool HasRedactedFields,
   IReadOnlyList<string> FieldNames,
   IReadOnlyList<string>? Languages = null,
   IReadOnlyDictionary<string, string>? EntityFields = null);
