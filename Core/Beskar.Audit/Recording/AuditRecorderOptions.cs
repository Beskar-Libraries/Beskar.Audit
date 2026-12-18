using System.Diagnostics;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Recording;

/// <summary>
/// Configuration options controlling <see cref="AuditRecorder"/> behavior.
/// </summary>
public sealed class AuditRecorderOptions
{
   /// <summary>
   /// Execution stage responsible for tamper-evident per-scope hash chaining (defaults to <see cref="AuditHashChainMode.Disabled"/>).
   /// Set to <see cref="AuditHashChainMode.InRecorder"/> to hash-chain directly inside <see cref="AuditRecorder"/>;
   /// use <see cref="AuditHashChainMode.PerShard"/> or <see cref="AuditHashChainMode.TransactionalStore"/> when delegating to sinks or database transactions.
   /// </summary>
   public AuditHashChainMode HashChainMode { get; set; } = AuditHashChainMode.Disabled;

   /// <summary>Time source used to stamp record timestamps and UUIDv7 identifiers.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

   /// <summary>Enables OpenTelemetry <see cref="Activity"/> spans on audit writes and operations.</summary>
   public bool EnableTracing { get; set; }

   /// <summary>Optional default BCP-47 language tag used when formatting event messages at write time.</summary>
   public string? DefaultLanguage { get; set; }
}
