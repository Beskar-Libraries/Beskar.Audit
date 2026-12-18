using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Benchmarks.Models;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Benchmarks.Core;

[MemoryDiagnoser]
public class IntegrityAndOpsBenchmarks
{
   private AuditRecord[] _chainedRecords = null!;
   private AuditPage _page50 = null!;
   private AuditScopeKey _scope;
   private AuditCheckpoint _hmacCheckpoint = null!;
   private AuditCheckpoint _ecdsaCheckpoint = null!;
   private HmacAuditCheckpointSigner _hmacSigner = null!;
   private EcdsaAuditCheckpointSigner _ecdsaSigner = null!;
   private AuditBatchHydrator _uncachedHydrator = null!;
   private AuditBatchHydrator _cachedHydrator = null!;
   private MemoryStream _exportStream = null!;

   [GlobalSetup]
   public async Task Setup()
   {
      _scope = new AuditScopeKey("guild", "g-42");
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.InRecorder },
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore());

      var directory = new Dictionary<string, AuditResolvedEntity>(50, StringComparer.Ordinal);

      for (var i = 0; i < 50; i++)
      {
         var id = $"u-{i.ToString(CultureInfo.InvariantCulture)}";
         directory[id] = new AuditResolvedEntity
         {
            Id = id,
            EntityType = "user",
            DisplayName = $"User {i.ToString(CultureInfo.InvariantCulture)}"
         };
      }

      for (var i = 0; i < 1000; i++)
      {
         var actor = $"u-{(i % 50).ToString(CultureInfo.InvariantCulture)}";
         var target = $"u-{((i + 1) % 50).ToString(CultureInfo.InvariantCulture)}";

         await recorder.RecordRawAsync(
            eventCode: "guild.member.updated",
            category: "moderation",
            severity: AuditSeverity.Info,
            scopeType: "guild",
            scopeId: "g-42",
            actorId: actor,
            targetId: target,
            message: $"Updated member {target}");
      }

      _chainedRecords = [.. sink.Snapshot()];
      _page50 = new AuditPage(_chainedRecords[..50], null, HasMore: true);

      _hmacSigner = new HmacAuditCheckpointSigner("benchmark-checkpoint-secret", "hmac-bench");
      _ecdsaSigner = new EcdsaAuditCheckpointSigner("ecdsa-bench");

      var head = _chainedRecords[^1];
      _hmacCheckpoint = AuditChainVerifier.CreateCheckpoint(_scope, head.ScopeSequence, head.Hash, _hmacSigner, Sha256AuditHasher.Instance);
      _ecdsaCheckpoint = AuditChainVerifier.CreateCheckpoint(_scope, head.ScopeSequence, head.Hash, _ecdsaSigner, Sha256AuditHasher.Instance);

      var resolver = new BenchmarkEntityResolver("user", directory);
      var cachedResolver = new CachingAuditBatchEntityResolver(resolver, TimeSpan.FromMinutes(10));

      _uncachedHydrator = new AuditBatchHydrator([resolver]);
      _cachedHydrator = new AuditBatchHydrator([cachedResolver]);
      await _cachedHydrator.HydrateAsync(_page50);

      _exportStream = new MemoryStream(512 * 1024);
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      _hmacSigner.Dispose();
      _ecdsaSigner.Dispose();
      _exportStream.Dispose();
   }

   [Benchmark]
   public AuditHash Sha256HashSingleRecord()
      => Sha256AuditHasher.Instance.ComputeRecordHash(_chainedRecords[0], AuditSequenceNumber.First, AuditHash.Genesis);

   [Benchmark]
   public ValueTask<AuditChainVerificationResult> VerifyChain1000Records()
      => AuditChainVerifier.VerifyAsync(AsAsyncEnumerable(_chainedRecords), _hmacCheckpoint, _hmacSigner, Sha256AuditHasher.Instance);

   [Benchmark]
   public bool HmacCheckpointSignAndVerify()
   {
      var head = _chainedRecords[^1];
      var ckpt = AuditChainVerifier.CreateCheckpoint(_scope, head.ScopeSequence, head.Hash, _hmacSigner, Sha256AuditHasher.Instance);

      return AuditChainVerifier.VerifyCheckpointSignature(ckpt, _hmacSigner, Sha256AuditHasher.Instance);
   }

   [Benchmark]
   public bool EcdsaP256CheckpointSignAndVerify()
   {
      var head = _chainedRecords[^1];
      var ckpt = AuditChainVerifier.CreateCheckpoint(_scope, head.ScopeSequence, head.Hash, _ecdsaSigner, Sha256AuditHasher.Instance);

      return AuditChainVerifier.VerifyCheckpointSignature(ckpt, _ecdsaSigner, Sha256AuditHasher.Instance);
   }

   [Benchmark]
   public ValueTask<AuditHydratedPage> HydratePage50Uncached()
      => _uncachedHydrator.HydrateAsync(_page50);

   [Benchmark]
   public ValueTask<AuditHydratedPage> HydratePage50Cached()
      => _cachedHydrator.HydrateAsync(_page50);

   [Benchmark]
   public async Task<long> Export1000RecordsNdjson()
   {
      _exportStream.SetLength(0);
      await AuditExporter.ExportNdjsonAsync(AsAsyncEnumerable(_chainedRecords), _exportStream);

      return _exportStream.Length;
   }

   [Benchmark]
   public async Task<long> Export1000RecordsCsv()
   {
      _exportStream.SetLength(0);
      await AuditExporter.ExportAsync(
         AsAsyncEnumerable(_chainedRecords),
         _exportStream,
         new AuditExportOptions { Format = AuditExportFormat.Csv });

      return _exportStream.Length;
   }

   [Benchmark]
   public async Task<long> Export1000RecordsCef()
   {
      _exportStream.SetLength(0);
      await AuditExporter.ExportAsync(
         AsAsyncEnumerable(_chainedRecords),
         _exportStream,
         new AuditExportOptions { Format = AuditExportFormat.Cef });

      return _exportStream.Length;
   }

   private static async IAsyncEnumerable<AuditRecord> AsAsyncEnumerable(AuditRecord[] records)
   {
      for (var i = 0; i < records.Length; i++)
      {
         yield return records[i];
      }

      await Task.CompletedTask;
   }
}
