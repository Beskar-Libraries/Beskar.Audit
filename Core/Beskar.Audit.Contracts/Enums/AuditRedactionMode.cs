using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Redaction strategy applied to sensitive audit fields before persistence.
/// </summary>
[FastEnum]
public enum AuditRedactionMode : byte
{
   /// <summary>Replaces the entire value with the configured mask (fail-closed default).</summary>
   Full = 0,

   /// <summary>Preserves the leading character and domain of an email address.</summary>
   Email = 1,

   /// <summary>Preserves only the trailing four characters.</summary>
   Last4 = 2,

   /// <summary>Replaces the value with a deterministic salted cryptographic hash.</summary>
   Hash = 3,

   /// <summary>Omits the property from the serialized payload.</summary>
   Remove = 4
}
