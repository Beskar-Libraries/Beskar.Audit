using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Cryptographically signed checkpoint anchoring a scope's tamper-evident hash chain at a sequence head.
/// </summary>
public sealed record AuditCheckpoint(
   AuditCheckpointId Id,
   AuditScopeKey Scope,
   AuditSequenceNumber UpToSequence,
   AuditHash HeadHash,
   DateTimeOffset SignedAtUtc,
   string KeyId,
   AuditCheckpointAlgorithm Algorithm,
   string SignatureBase64);
