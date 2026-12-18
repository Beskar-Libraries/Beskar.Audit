using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Benchmarks.Helpers;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Security;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Benchmarks;

[MemoryDiagnoser]
public class EfCoreReadAndOpsBenchmarks
{
   private string _dbPath = null!;
   private SqliteDbContextFactory _factory = null!;
   private EfCoreAuditReader<BenchmarkAuditDbContext> _reader = null!;
   private EfCoreAuditSubjectKeyStore<BenchmarkAuditDbContext> _wrappedKeyStore = null!;
   private EfCoreAuditOutboxRelay<BenchmarkAuditDbContext> _outboxRelay = null!;
   private EfCoreFactoryAuditSink<BenchmarkAuditDbContext> _outboxWriter = null!;
   private AuditQuery _pageQuery = null!;
   private AuditScopeKey _chainScope;

   [GlobalSetup]
   public async Task Setup()
   {
      _dbPath = Path.Combine(Path.GetTempPath(), $"beskar-ef-read-bench-{Guid.NewGuid():N}.db");
      var connString = $"Data Source={_dbPath};Cache=Shared";

      var options = new DbContextOptionsBuilder<BenchmarkAuditDbContext>()
         .UseSqlite(connString)
         .Options;

      _factory = new SqliteDbContextFactory(options);

      await using (var db = _factory.CreateDbContext())
      {
         await db.Database.EnsureCreatedAsync();
         await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");
      }

      var chainedSink = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, EnableTransactionalHashChain = true },
         Sha256AuditHasher.Instance);

      _chainScope = new AuditScopeKey("guild", "g-chain");
      var seedTime = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var seedRecords = new AuditRecord[500];

      for (var i = 0; i < seedRecords.Length; i++)
      {
         var ts = seedTime.AddMilliseconds(i);
         seedRecords[i] = new AuditRecord
         {
            Id = AuditRecordId.NewId(ts),
            OccurredAtUtc = ts,
            EventCode = "guild.role.updated",
            EventVersion = 1,
            Category = "moderation",
            Severity = AuditSeverity.Notice,
            ScopeType = "guild",
            ScopeId = "g-chain",
            ActorId = "u-admin",
            TargetId = $"role-{(i % 20).ToString(CultureInfo.InvariantCulture)}",
            Message = "Role permissions updated",
            PayloadJson = """{"permissions":1024}"""
         };
      }

      await chainedSink.WriteBatchAsync(seedRecords);

      _reader = new EfCoreAuditReader<BenchmarkAuditDbContext>(_factory, Sha256AuditHasher.Instance);

      var masterKek = new byte[32];

      for (var i = 0; i < masterKek.Length; i++)
      {
         masterKek[i] = (byte)(i + 1);
      }

      _wrappedKeyStore = new EfCoreAuditSubjectKeyStore<BenchmarkAuditDbContext>(_factory, masterKek);
      _wrappedKeyStore.GetOrCreateKey("subject-bench-1");

      _outboxWriter = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, EnableOutbox = true },
         Sha256AuditHasher.Instance);

      _outboxRelay = new EfCoreAuditOutboxRelay<BenchmarkAuditDbContext>(
         _factory,
         NullAuditSink.Instance,
         new EfCoreAuditOutboxRelayOptions { BatchSize = 50 });

      _pageQuery = new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-chain",
         Limit = 50,
         SortDirection = AuditSortDirection.Descending
      };
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      _wrappedKeyStore.Dispose();
      SqliteConnection.ClearAllPools();

      DeleteIfExists(_dbPath);
      DeleteIfExists(_dbPath + "-wal");
      DeleteIfExists(_dbPath + "-shm");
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

   [Benchmark]
   public byte[]? SubjectKeyStoreUnwrapExistingDek()
      => _wrappedKeyStore.TryGetKey("subject-bench-1");

   [Benchmark]
   public async ValueTask<EfCoreAuditOutboxBatchResult> OutboxStageAndRelay10Records()
   {
      var now = DateTimeOffset.UtcNow;
      var batch = new AuditRecord[10];

      for (var i = 0; i < batch.Length; i++)
      {
         batch[i] = new AuditRecord
         {
            Id = AuditRecordId.NewId(now),
            OccurredAtUtc = now,
            EventCode = "outbox.bench",
            EventVersion = 1,
            Category = "ops",
            Severity = AuditSeverity.Info,
            ScopeType = "guild",
            ScopeId = "g-outbox",
            Message = "Outbox relay benchmark"
         };
      }

      await _outboxWriter.WriteBatchAsync(batch);

      return await _outboxRelay.ProcessBatchAsync();
   }

   private static void DeleteIfExists(string path)
   {
      if (File.Exists(path))
      {
         File.Delete(path);
      }
   }
}
