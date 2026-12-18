using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Benchmarks.Helpers;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Benchmarks;

[MemoryDiagnoser]
public class EfCoreWriteBenchmarks
{
   [Params(50, 250)]
   public int BatchSize { get; set; }

   private string _dbPath = null!;
   private SqliteDbContextFactory _factory = null!;
   private DbContextOptions<BenchmarkAuditDbContext> _interceptorOptions = null!;
   private EfCoreFactoryAuditSink<BenchmarkAuditDbContext> _standardSink = null!;
   private EfCoreFactoryAuditSink<BenchmarkAuditDbContext> _bulkSink = null!;
   private EfCoreFactoryAuditSink<BenchmarkAuditDbContext> _chainedSink = null!;
   private EfCoreFactoryAuditSink<BenchmarkAuditDbContext> _outboxSink = null!;
   private int _roleCounter;

   [GlobalSetup]
   public async Task Setup()
   {
      _dbPath = Path.Combine(Path.GetTempPath(), $"beskar-ef-write-bench-{Guid.NewGuid():N}.db");
      var connString = $"Data Source={_dbPath};Cache=Shared";

      var options = new DbContextOptionsBuilder<BenchmarkAuditDbContext>()
         .UseSqlite(connString)
         .Options;

      _factory = new SqliteDbContextFactory(options);

      var interceptor = new BeskarAuditSaveChangesInterceptor(
         hasher: Sha256AuditHasher.Instance,
         options: new EfCoreAuditInterceptorOptions { EnableTransactionalHashChain = false });

      _interceptorOptions = new DbContextOptionsBuilder<BenchmarkAuditDbContext>()
         .UseSqlite(connString)
         .AddInterceptors(interceptor)
         .Options;

      await using (var db = _factory.CreateDbContext())
      {
         await db.Database.EnsureCreatedAsync();
         await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");
      }

      _standardSink = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, UseBulkInsert = false },
         Sha256AuditHasher.Instance);

      _bulkSink = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, UseBulkInsert = true },
         Sha256AuditHasher.Instance);

      _chainedSink = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, EnableTransactionalHashChain = true },
         Sha256AuditHasher.Instance);

      _outboxSink = new EfCoreFactoryAuditSink<BenchmarkAuditDbContext>(
         _factory,
         new EfCoreAuditSinkOptions { AutoSaveChanges = true, EnableOutbox = true },
         Sha256AuditHasher.Instance);
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      SqliteConnection.ClearAllPools();

      DeleteIfExists(_dbPath);
      DeleteIfExists(_dbPath + "-wal");
      DeleteIfExists(_dbPath + "-shm");
   }

   [Benchmark(Baseline = true)]
   public ValueTask FactorySinkStandardBatch()
      => _standardSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "std"));

   [Benchmark]
   public ValueTask FactorySinkBulkInsertBatch()
      => _bulkSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "bulk"));

   [Benchmark]
   public ValueTask FactorySinkTransactionalHashChainBatch()
      => _chainedSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "chain"));

   [Benchmark]
   public ValueTask FactorySinkWithOutboxBatch()
      => _outboxSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "outbox"));

   [Benchmark]
   public async ValueTask ScopedSinkStageAndSaveBatch()
   {
      await using var db = _factory.CreateDbContext();
      var scopedSink = new EfCoreAuditSink<BenchmarkAuditDbContext>(
         db,
         new EfCoreAuditSinkOptions { AutoSaveChanges = false },
         Sha256AuditHasher.Instance);

      await scopedSink.WriteBatchAsync(CreateFreshBatch(BatchSize, "scoped"));
      await db.SaveChangesAsync();
   }

   [Benchmark]
   public async ValueTask SaveChangesInterceptorSingleEntity()
   {
      await using var db = new BenchmarkAuditDbContext(_interceptorOptions);
      var num = Interlocked.Increment(ref _roleCounter);

      db.Roles.Add(new BenchmarkTrackedRole
      {
         GuildId = "g-42",
         Name = $"Role-{num.ToString(CultureInfo.InvariantCulture)}",
         WebhookSecret = "whsec_bench_secret"
      });

      await db.SaveChangesAsync();
   }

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
            EventCode = "guild.member.updated",
            EventVersion = 1,
            Category = "moderation",
            Severity = AuditSeverity.Info,
            ScopeType = "guild",
            ScopeId = $"{scopePrefix}-{(i % 4).ToString(CultureInfo.InvariantCulture)}",
            ActorId = "u-mod",
            TargetId = $"u-{i.ToString(CultureInfo.InvariantCulture)}",
            Message = "Member updated",
            PayloadJson = """{"role":"member","level":3}"""
         };
      }

      return records;
   }

   private static void DeleteIfExists(string path)
   {
      if (File.Exists(path))
      {
         File.Delete(path);
      }
   }
}
