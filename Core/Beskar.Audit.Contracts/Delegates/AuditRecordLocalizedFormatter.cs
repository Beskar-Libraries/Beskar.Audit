using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Contracts.Delegates;

/// <summary>
/// Delegate formatting a persisted <see cref="AuditRecord"/> in a target language without reflection.
/// </summary>
public delegate string? AuditRecordLocalizedFormatter(
   AuditRecord record,
   string? language,
   IAuditRedactor? redactor = null,
   IAuditPersonalDataProtector? protector = null,
   IAuditUpcasterPipeline? upcasters = null);
