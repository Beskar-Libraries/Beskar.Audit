using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Contracts.Tests.Helpers;

public sealed class ContractRecordingProtector : IAuditPersonalDataProtector
{
   public int UnprotectCalls { get; private set; }

   public string? Protect(string? subjectId, string propertyName, string? plaintext)
      => plaintext is null ? null : $"ENC:{propertyName}:{plaintext}";

   public string? Unprotect(string propertyName, string? protectedValue)
   {
      UnprotectCalls++;

      if (protectedValue is null)
      {
         return null;
      }

      var prefix = $"ENC:{propertyName}:";

      return protectedValue.StartsWith(prefix, StringComparison.Ordinal)
         ? protectedValue[prefix.Length..]
         : protectedValue;
   }
}
