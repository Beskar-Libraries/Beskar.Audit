using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Generator.Tests.Helpers;

public sealed class DelegateAuditUpcasterPipeline(
   Func<string, int, int, ReadOnlyMemory<byte>, ReadOnlyMemory<byte>> handler) : IAuditUpcasterPipeline
{
   public int InvocationCount { get; private set; }

   public ReadOnlyMemory<byte> Upcast(
      string eventCode,
      int currentVersion,
      int targetVersion,
      ReadOnlyMemory<byte> utf8Json)
   {
      InvocationCount++;
      return handler(eventCode, currentVersion, targetVersion, utf8Json);
   }
}
