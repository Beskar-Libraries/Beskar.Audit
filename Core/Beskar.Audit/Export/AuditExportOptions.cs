using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Export;

/// <summary>
/// Options controlling compliance and SIEM audit export formatting.
/// </summary>
public sealed class AuditExportOptions
{
   /// <summary>Target export serialization format (defaults to <see cref="AuditExportFormat.Ndjson"/>).</summary>
   public AuditExportFormat Format { get; set; } = AuditExportFormat.Ndjson;

   /// <summary>When <c>true</c>, prefixes leading spreadsheet formula characters in CSV cells to prevent formula injection.</summary>
   public bool NeutralizeCsvFormulaInjection { get; set; } = true;

   /// <summary>CEF device vendor header field.</summary>
   public string DeviceVendor { get; set; } = "Beskar";

   /// <summary>CEF device product header field.</summary>
   public string DeviceProduct { get; set; } = "Beskar.Audit";

   /// <summary>CEF device version header field.</summary>
   public string DeviceVersion { get; set; } = "11.0.0";

   /// <summary>Optional custom or localized message formatter applied to each exported record.</summary>
   public Func<AuditRecord, string?>? MessageFormatter { get; set; }
}
