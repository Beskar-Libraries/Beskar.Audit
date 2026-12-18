using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Source field from which an entity identifier is extracted during read-time batch hydration.
/// </summary>
[FastEnum]
public enum AuditEntityReferenceKind : byte
{
   /// <summary>Extracts the identifier from the record's actor field.</summary>
   Actor = 0,

   /// <summary>Extracts the identifier from the record's target field.</summary>
   Target = 1,

   /// <summary>Extracts the identifier from the record's owning scope field.</summary>
   Scope = 2,

   /// <summary>Extracts the identifier from the record's GDPR data subject field.</summary>
   Subject = 3,

   /// <summary>Extracts the identifier from a named property in the UTF-8 JSON payload.</summary>
   PayloadField = 4,

   /// <summary>Extracts the identifier from a named property in the extra fields payload.</summary>
   ExtraField = 5,

   /// <summary>Extracts identifiers using a custom extractor delegate.</summary>
   Custom = 6
}
