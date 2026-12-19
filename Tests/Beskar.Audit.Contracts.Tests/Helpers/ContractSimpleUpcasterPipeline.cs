using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Contracts.Tests.Helpers;

public sealed class ContractSimpleUpcasterPipeline(
   Func<string, int, int, ReadOnlyMemory<byte>, ReadOnlyMemory<byte>> transform) : IAuditUpcasterPipeline
{
   public int UpcastCalls { get; private set; }

   public ReadOnlyMemory<byte> Upcast(string eventCode, int fromVersion, int targetVersion, ReadOnlyMemory<byte> payloadUtf8)
   {
      UpcastCalls++;
      return transform(eventCode, fromVersion, targetVersion, payloadUtf8);
   }
}
