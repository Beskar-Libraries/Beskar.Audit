# Hash Chains & Checkpoints

Each audit scope (`ScopeType:ScopeId` or global) can maintain a monotonic `ScopeSequence` (`1, 2, 3, ...`) and a SHA-256 hash chain linking every record to its predecessor (`PreviousHash` → `Hash`).

## Chaining Modes (`AuditHashChainMode`)

| Mode | Where hashes are stamped | Use case |
| --- | --- | --- |
| `Disabled` | None (default) | Maximum write speed when tamper proofs aren't required. |
| `InRecorder` | Inside `AuditRecorder` (recorder-wide lock + `IAuditHashStateStore`) | Single-node services or tests. |
| `PerShard` | Lock-free inside `ShardedBufferedAuditSink` workers | High-throughput multi-core ingestion (e.g., PostgreSQL `COPY`). |
| `TransactionalStore` | Inside the database transaction (`AuditScopeHeadEntity`) | Multi-pod services backed by EF Core. |

`Sha256AuditHasher` (and `DefaultAuditHasher`) length-prefixes every canonical field — including forensic fields (`Id`, `Message`, `TraceId`, `CorrelationId`, `OperationId`, `ClientIp`, `UserAgent`) — in big-endian bytes to prevent field-boundary collision attacks and uses `CryptographicOperations.FixedTimeEquals` for digest comparisons.

> [!NOTE]
> `InRecorder` (with default `InMemoryAuditHashStateStore`) and `PerShard` chain heads live in memory per process. Do not place dropping, sampling, or filtering sinks downstream of `InRecorder` or `PerShard`, as omitted records break sequence continuity.

## Signed Checkpoints & O(delta) Verification

Sign chain heads with `HmacAuditCheckpointSigner` (symmetric, 32+ byte secret) or `EcdsaAuditCheckpointSigner` (asymmetric NIST P-256 / ES256 for offline public-key verification):

```csharp
using var signer = new EcdsaAuditCheckpointSigner("es256-2026");
var publicPem = signer.ExportPublicKeyPem();

var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, last.ScopeSequence, last.Hash, signer);

// Offline auditor holding only the public key PEM:
using var verifier = EcdsaAuditCheckpointSigner.FromPublicKeyPem(publicPem, "es256-2026");
var full = await AuditChainVerifier.VerifyAsync(orderedRecords, checkpoint, verifier);

// O(delta) verification of only records written after a trusted checkpoint:
var delta = await AuditChainVerifier.VerifyRangeAsync(
   recordsAfterCheckpoint,
   checkpoint.UpToSequence.Next(),
   checkpoint.HeadHash);
```

## Failure Diagnostics (`AuditChainFailureReason`)

`AuditChainVerificationResult` reports `IsValid`, `VerifiedCount`, `LastVerifiedSequence`, `HeadHash`, `FirstInvalidRecordId`, `FailureReason`, and `FailureDetail`:
- `MissingHash`
- `SequenceGap`
- `PreviousHashMismatch`
- `HashMismatch` (content tampered)
- `CheckpointMismatch` (digest mismatch or truncated chain)
- `InvalidSignature`

See [Beskar.Audit.Example.TamperForensics](../../Examples/Beskar.Audit.Example.TamperForensics/Program.cs).
