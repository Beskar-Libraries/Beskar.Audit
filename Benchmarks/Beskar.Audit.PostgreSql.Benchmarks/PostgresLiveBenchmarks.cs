using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Buffering;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Benchmarks;

[MemoryDiagnoser]
public class PostgresLiveBenchmarks
{
   private const string DefaultConnectionString =
      "Host=localhost;Port=5439;Database=beskar_audit;Username=beskar;Password=beskar_dev_password";

   [Params(100, 1000)]
   public int BatchSize { get; set; }

   private string _schemaName = null!;
   private NpgsqlDataSource _dataSource = null!;
   private PostgresAuditSchemaOptions _schemaOptions = null!;
   private PostgresCopyAuditSink _copySink = null!;
   private ShardedBufferedAuditSink _shardedSink = null!;
   private PostgresAuditReader _reader = null!;
   private AuditQuery _pageQuery = null!;
   private AuditScopeKey _chainScope;

   [GlobalSetup]
   public async Task Setup()
   {
      var connectionString = Environment.GetEnvironmentVariable("BESKAR_AUDIT_PG_CONN");

      if (string.IsNullOrWhiteSpace(connectionString))
      {
         connectionString = DefaultConnectionString;
      }

      _schemaName = "bench_" + Guid.NewGuid().ToString("N")[..12];
      _dataSource = NpgsqlDataSource.Create(connectionString);

      await using (var conn = await _dataSource.OpenConnectionAsync())
      await using (var createSchema = new NpgsqlCommand($"CREATE SCHEMA IF NOT EXISTS \"{_schemaName}\";", conn))
      {
         await createSchema.ExecuteNonQueryAsync();
      }

      _schemaOptions = new PostgresAuditSchemaOptions
      {
         Schema = _schemaName,
         EntriesTableName = "audit_logs",
         CheckpointsTableName = "audit_checkpoints",
         IndexProfile = PostgresAuditIndexProfile.HighThroughput,
         UseSnakeCaseColumnNames = true
      };

      await PostgresAuditSchemaSql.EnsureSchemaAsync(_dataSource, _schemaOptions, partitioned: true);

      var nowUtc = DateTimeOffset.UtcNow;
      var startMonth = new DateTimeOffset(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, TimeSpan.Zero);

      await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(
         _dataSource,
         startMonth,
         monthsCount: 2,
         _schemaOptions.EntriesTableName,
         _schemaOptions.Schema);

      _copySink = new PostgresCopyAuditSink(_dataSource, _schemaOptions);
      _reader = new PostgresAuditReader(_dataSource, _schemaOptions, Sha256AuditHasher.Instance);

      _shardedSink = new ShardedBufferedAuditSink(
         _copySink,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 4,
            BoundedCapacityPerShard = 8_192,
            MaxBatchSize = 1000,
            FlushInterval = TimeSpan.FromMilliseconds(25),
            AssignHashChainPerShard = true
         },
         Sha256AuditHasher.Instance);

      _chainScope = new AuditScopeKey("tenant", "pg-chain");

      var recorder = new AuditRecorder(
         _copySink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.InRecorder },
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore());

      var seedBatch = new List<AuditRecord>(500);

      for (var i = 0; i < 500; i++)
      {
         seedBatch.Add(await recorder.RecordRawAsync(
            eventCode: "pg.seed.event",
            category: "ops",
            severity: AuditSeverity.Info,
            scopeType: "tenant",
            scopeId: "pg-chain",
            actorId: "u-bench",
            targetId: $"res-{i.ToString(CultureInfo.InvariantCulture)}",
            message: "Seeded chained event"));
      }

      _pageQuery = new AuditQuery
      {
         ScopeType = "tenant",
         ScopeId = "pg-chain",
         Limit = 50,
         SortDirection = AuditSortDirection.Descending
      };
   }

   [GlobalCleanup]
   public async Task Cleanup()
   {
      if (_shardedSink is not null)
      {
         await _shardedSink.DisposeAsync();
      }

      if (_dataSource is not null)
      {
         try
         {
            await using var conn = await _dataSource.OpenConnectionAsync();
            await using var drop = new NpgsqlCommand($"DROP SCHEMA IF EXISTS \"{_schemaName}\" CASCADE;", conn);
            await drop.ExecuteNonQueryAsync();
         }
         finally
         {
            await _dataSource.DisposeAsync();
         }
      }
   }

   [Benchmark(Baseline = true)]
   public ValueTask BinaryCopyWriteBatch()
      => _copySink.WriteBatchAsync(CreateFreshBatch(BatchSize, "copy"));

   [Benchmark]
   public async ValueTask ShardedChainedCopyWriteBatch()
   {
      await _shardedSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "sharded"));
      await _shardedSink.FlushAsync();
   }

   [Benchmark]
   public ValueTask<AuditPage> QueryKeysetPage50()
      => _reader.QueryPageAsync(_pageQuery);

   [Benchmark]
   public ValueTask<long> CountScope500()
      => _reader.CountAsync(_pageQuery);

   [Benchmark]
   public ValueTask<AuditChainVerificationResult> VerifyChain500Records()
      => _reader.VerifyChainAsync(_chainScope);

   private static AuditRecord[] CreateFreshBatch(int count, string scopePrefix)
   {
      var now = DateTimeOffset.UtcNow;
      var records = new AuditRecord[count];

      for (var i = 0; i < count; i++)
      {
         records[i] = new AuditRecord
         {
            Id = AuditRecordId.NewId(now),
            OccurredAtUtc = now,
            EventCode = "pg.copy.bench",
            EventVersion = 1,
            Category = "ops",
            Severity = AuditSeverity.Info,
            ScopeType = "tenant",
            ScopeId = $"{scopePrefix}-{(i % 8).ToString(CultureInfo.InvariantCulture)}",
            ActorId = "svc-ingest",
            TargetId = $"item-{i.ToString(CultureInfo.InvariantCulture)}",
            Message = "High-throughput PostgreSQL binary COPY event",
            PayloadJson = """{"region":"eu-central","bytes":256}"""
         };
      }

      return records;
   }
}
