using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Output serialization format for compliance and SIEM audit exports.
/// </summary>
[FastEnum]
public enum AuditExportFormat : byte
{
   /// <summary>Newline-delimited JSON (NDJSON).</summary>
   Ndjson = 0,

   /// <summary>RFC 4180 CSV with spreadsheet formula-injection neutralization.</summary>
   Csv = 1,

   /// <summary>ArcSight Common Event Format (CEF:0).</summary>
   Cef = 2
}
