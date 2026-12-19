using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Generator.Tests.Helpers;

public sealed class NullReturningPersonalDataProtector : IAuditPersonalDataProtector
{
   public string? Protect(string? subjectId, string propertyName, string? plaintext)
      => plaintext is null ? null : $"enc:v1:{subjectId ?? "_default"}:opaque";

   public string? Unprotect(string propertyName, string? protectedValue)
      => null;
}
