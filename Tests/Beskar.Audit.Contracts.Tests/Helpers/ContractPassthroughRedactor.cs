using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Contracts.Tests.Helpers;

public sealed class ContractPassthroughRedactor : IAuditRedactor
{
   public string? Redact(string? value, AuditRedactionMode mode, string mask)
      => value;

   public string? Hash(string? value)
      => value;
}
