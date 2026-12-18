using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Applies compile-time and runtime redaction or deterministic salted hashing to sensitive audit field values.
/// </summary>
public interface IAuditRedactor
{
   /// <summary>Redacts <paramref name="value"/> using the specified <paramref name="mode"/> and <paramref name="mask"/>.</summary>
   public string? Redact(string? value, AuditRedactionMode mode, string mask);

   /// <summary>Computes a deterministic salted cryptographic digest for <paramref name="value"/>.</summary>
   public string? Hash(string? value);
}
