using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Execution stage responsible for computing per-scope tamper-evident hash chains.
/// </summary>
[FastEnum]
public enum AuditHashChainMode : byte
{
   /// <summary>Tamper-evident hash chaining is disabled.</summary>
   Disabled = 0,

   /// <summary>Hash chains are assigned inside the audit recorder before sink dispatch.</summary>
   InRecorder = 1,

   /// <summary>Hash chains are assigned lock-free per scope shard inside a sharded sink.</summary>
   PerShard = 2,

   /// <summary>Hash chains are assigned atomically inside a transactional backing store.</summary>
   TransactionalStore = 3
}
