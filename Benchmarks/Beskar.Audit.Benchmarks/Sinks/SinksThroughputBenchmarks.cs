using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Shaping;

namespace Beskar.Audit.Benchmarks.Sinks;

[MemoryDiagnoser]
public class SinksThroughputBenchmarks
{
   [Params(100, 1000)]
   public int BatchSize { get; set; }

   private AuditRecord[] _records = null!;
   private string _tempDir = null!;
   private FileAuditSink _fileSink = null!;
   private BufferedAuditSink _bufferedSink = null!;
   private ShardedBufferedAuditSink _shardedSink = null!;
   private ShardedBufferedAuditSink _shardedChainedSink = null!;
   private SamplingAuditSink _samplingSink = null!;
   private BurstDeduplicatingAuditSink _burstSink = null!;

   [GlobalSetup]
   public void Setup()
   {
      var fixedUtc = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      _records = new AuditRecord[BatchSize];

      for (var i = 0; i < BatchSize; i++)
      {
         _records[i] = new AuditRecord
         {
            Id = AuditRecordId.NewId(fixedUtc),
            OccurredAtUtc = fixedUtc,
            EventCode = "telemetry.ping",
            EventVersion = 1,
            Category = "ops",
            Severity = AuditSeverity.Info,
            ScopeType = "tenant",
            ScopeId = $"t-{(i % 16).ToString(CultureInfo.InvariantCulture)}",
            ActorId = "svc-worker",
            TargetId = $"node-{(i % 8).ToString(CultureInfo.InvariantCulture)}",
            Message = "Heartbeat received",
            PayloadJson = """{"latencyMs":12,"ok":true}""",
            CorrelationId = $"corr-{(i % 64).ToString(CultureInfo.InvariantCulture)}"
         };
      }

      _tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-sink-bench-" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(_tempDir);

      _fileSink = new FileAuditSink(new FileAuditSinkOptions
      {
         DirectoryPath = _tempDir,
         FilePrefix = "bench",
         MaxFileSizeBytes = 64 * 1024 * 1024,
         FlushImmediately = false
      });

      _bufferedSink = new BufferedAuditSink(NullAuditSink.Instance, new BufferedAuditSinkOptions
      {
         BoundedCapacity = 16_384,
         MaxBatchSize = 512,
         FlushInterval = TimeSpan.FromMilliseconds(50)
      });

      _shardedSink = new ShardedBufferedAuditSink(NullAuditSink.Instance, new ShardedBufferedAuditSinkOptions
      {
         ShardCount = 4,
         BoundedCapacityPerShard = 8_192,
         MaxBatchSize = 512,
         FlushInterval = TimeSpan.FromMilliseconds(50),
         AssignHashChainPerShard = false
      });

      _shardedChainedSink = new ShardedBufferedAuditSink(
         NullAuditSink.Instance,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            BoundedCapacityPerShard = 8_192,
            MaxBatchSize = 512,
            FlushInterval = TimeSpan.FromMilliseconds(50),
            AssignHashChainPerShard = true
         },
         Sha256AuditHasher.Instance);

      _samplingSink = new SamplingAuditSink(NullAuditSink.Instance, new SamplingAuditSinkOptions
      {
         AlwaysKeepMinSeverity = AuditSeverity.Notice,
         DefaultSampleRate = 0.1,
         DeterministicKeySelector = static r => r.CorrelationId
      });

      _burstSink = new BurstDeduplicatingAuditSink(NullAuditSink.Instance, new BurstDeduplicatingAuditSinkOptions
      {
         Window = TimeSpan.FromSeconds(5),
         BypassMinSeverity = AuditSeverity.Warning
      });
   }

   [GlobalCleanup]
   public async Task Cleanup()
   {
      await _bufferedSink.DisposeAsync();
      await _shardedSink.DisposeAsync();
      await _shardedChainedSink.DisposeAsync();
      await _burstSink.DisposeAsync();
      await _fileSink.DisposeAsync();

      if (Directory.Exists(_tempDir))
      {
         Directory.Delete(_tempDir, recursive: true);
      }
   }

   [Benchmark(Baseline = true)]
   public async ValueTask InMemorySinkWriteBatch()
   {
      var sink = new InMemoryAuditSink();
      await sink.WriteBatchAsync(_records);
   }

   [Benchmark]
   public async ValueTask FileSinkWriteBatchNdjson()
   {
      await _fileSink.WriteBatchAsync(_records);
      await _fileSink.FlushAsync();
   }

   [Benchmark]
   public async ValueTask BufferedSinkWriteAndFlush()
   {
      await _bufferedSink.WriteBatchAsync(_records);
      await _bufferedSink.FlushAsync();
   }

   [Benchmark]
   public async ValueTask ShardedBufferedSinkWriteAndFlush()
   {
      await _shardedSink.WriteBatchAsync(_records);
      await _shardedSink.FlushAsync();
   }

   [Benchmark]
   public async ValueTask ShardedBufferedSinkWithPerShardHashChain()
   {
      await _shardedChainedSink.WriteBatchAsync(_records);
      await _shardedChainedSink.FlushAsync();
   }

   [Benchmark]
   public ValueTask SamplingSinkDeterministicBatch()
      => _samplingSink.WriteBatchAsync(_records);

   [Benchmark]
   public async ValueTask BurstDeduplicatingSinkBatch()
   {
      await ((IAuditSink)_burstSink).WriteBatchAsync(_records);
      await _burstSink.FlushSummariesAsync(flushAll: true);
   }
}
