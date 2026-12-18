using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.DependencyInjection;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.Example.EntityFrameworkCore.Data;
using Beskar.Audit.Example.EntityFrameworkCore.Entities;
using Beskar.Audit.Example.EntityFrameworkCore.Events;
using Beskar.Audit.Example.EntityFrameworkCore.Sinks;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

const string sqliteConnectionString = "DataSource=beskar-ef-example;Mode=Memory;Cache=Shared";
await using var keepAliveSqlite = new SqliteConnection(sqliteConnectionString);
await keepAliveSqlite.OpenAsync();

var masterKek = RandomNumberGenerator.GetBytes(32);
var siemSink = new ConsoleSiemSink();
var services = new ServiceCollection();

services.AddDbContextFactory<AppDbContext>((provider, options) =>
{
   options.UseSqlite(sqliteConnectionString);
   options.AddInterceptors(provider.GetRequiredService<BeskarAuditSaveChangesInterceptor>());
});

services.AddBeskarAudit()
   .AddEfCoreSubjectKeyStore<AppDbContext>(masterKek)
   .UseCryptoShredding()
   .AddEfCoreSaveChangesInterceptor(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
      o.DefaultSeverity = AuditSeverity.Notice;
   })
   .AddEfCoreFactorySink<AppDbContext>(o =>
   {
      o.EnableTransactionalHashChain = true;
      o.EnableOutbox = true;
      o.UseBulkInsert = true;
   })
   .AddEfCoreOutboxRelay<AppDbContext>(siemSink, o => o.BatchSize = 50);

await using var provider = services.BuildServiceProvider();

var dbFactory = provider.GetRequiredService<IDbContextFactory<AppDbContext>>();
var bulkSink = provider.GetRequiredService<EfCoreFactoryAuditSink<AppDbContext>>();
var reader = provider.GetRequiredService<EfCoreAuditReader<AppDbContext>>();
var outboxRelay = provider.GetRequiredService<EfCoreAuditOutboxRelay<AppDbContext>>();
var keyStore = provider.GetRequiredService<IAuditSubjectKeyStore>();
var protector = provider.GetRequiredService<IAuditPersonalDataProtector>();
var hasher = provider.GetRequiredService<IAuditHasher>();

await using (var setupDb = await dbFactory.CreateDbContextAsync())
{
   await setupDb.Database.EnsureCreatedAsync();
}

Console.WriteLine("=== 1. Automatic SaveChanges Interceptor (Zero Audit Code in Domain Logic) ===");

var workspaceId = Guid.CreateVersion7();

using (AuditAmbientContext.Push(actorId: "u-admin", traceId: "tr-ef-01", clientIp: "198.51.100.11"))
{
   await using var db = await dbFactory.CreateDbContextAsync();

   var workspace = new WorkspaceEntity
   {
      Id = workspaceId,
      TenantId = "acme",
      Name = "Acme Core",
      SeatLimit = 25,
      BillingEmail = "finance@acme.example",
      WebhookSecret = "whsec_live_987654",
      OwnerFullName = "Bo-Katan Kryze",
      ConcurrencyScratch = "v1"
   };

   db.Workspaces.Add(workspace);
   await db.SaveChangesAsync();

   workspace.Name = "Acme Enterprise";
   workspace.SeatLimit = 100;
   workspace.ConcurrencyScratch = "v2-ignored";
   await db.SaveChangesAsync();
}

var acmeScope = new AuditScopeKey("tenant", "acme");
var acmePage = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "tenant",
   ScopeId = "acme",
   SortDirection = AuditSortDirection.Ascending
});

Console.WriteLine($"  Auto-captured {acmePage.Items.Count.ToString(CultureInfo.InvariantCulture)} entity audit records.");
Console.WriteLine($"  Create payload: {acmePage.Items[0].PayloadJson}");
Console.WriteLine($"  Update payload: {acmePage.Items[1].PayloadJson}");

Console.WriteLine();
Console.WriteLine("=== 2. Atomic Rollback Guarantee (0 Orphan Audit Entries) ===");

await using (var txDb = await dbFactory.CreateDbContextAsync())
{
   var scopedSink = new EfCoreAuditSink<AppDbContext>(
      txDb,
      new EfCoreAuditSinkOptions { AutoSaveChanges = false, EnableTransactionalHashChain = true },
      hasher);

   var scopedRecorder = new AuditRecorder(scopedSink);

   await using var tx = await txDb.Database.BeginTransactionAsync();
   await scopedRecorder.ForTenant("acme").BillingPlanChangedAsync("u-admin", "Starter", "Enterprise", 499m);
   await txDb.SaveChangesAsync();
   await tx.RollbackAsync();
}

var countAfterRollback = await reader.CountAsync(new AuditQuery { ScopeType = "tenant", ScopeId = "acme" });
Console.WriteLine($"  Entries in 'acme' after rolled-back transaction: {countAfterRollback.ToString(CultureInfo.InvariantCulture)} (still 2!)");

Console.WriteLine();
Console.WriteLine("=== 3. Transactional Outbox Relay (At-Least-Once SIEM Delivery) ===");

var relayResult = await outboxRelay.ProcessBatchAsync();
Console.WriteLine($"  Outbox processed={relayResult.Processed.ToString(CultureInfo.InvariantCulture)}, pending={((await outboxRelay.GetPendingCountAsync()).ToString(CultureInfo.InvariantCulture))}");

Console.WriteLine();
Console.WriteLine("=== 4. Parameterized SQL Bulk Insert (500 Chained Rows Across 5 Tenants) ===");

var bulkBatch = new List<AuditRecord>(500);
var now = DateTimeOffset.UtcNow;

for (var i = 0; i < 500; i++)
{
   var tenant = "tenant-" + ((i % 5) + 1).ToString(CultureInfo.InvariantCulture);

   bulkBatch.Add(new AuditRecord
   {
      Id = AuditRecordId.NewId(now.AddMilliseconds(i)),
      OccurredAtUtc = now.AddMilliseconds(i),
      EventCode = "api.request.authorized",
      EventVersion = 1,
      Category = "api",
      Severity = i % 10 == 0 ? AuditSeverity.Notice : AuditSeverity.Info,
      ScopeType = "tenant",
      ScopeId = tenant,
      ActorId = "svc-gateway",
      PayloadJson = """{"method":"POST"}"""
   });
}

var sw = Stopwatch.StartNew();
await bulkSink.WriteBatchAsync(bulkBatch);
sw.Stop();

Console.WriteLine($"  Bulk-inserted 500 chained + outbox rows in {sw.Elapsed.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)} ms.");

Console.WriteLine();
Console.WriteLine("=== 5. Signed Checkpoint + O(delta) Hash-Chain Verification ===");

// Demo secret only — load from a secret vault or KMS in production.
using var hmacSigner = new HmacAuditCheckpointSigner("ef-checkpoint-signing-key-32bytes", "ef-k1");
var tenant1Scope = new AuditScopeKey("tenant", "tenant-1");
var checkpoint = await reader.CreateAndStoreCheckpointAsync(tenant1Scope, hmacSigner);

await bulkSink.WriteAsync(new AuditRecord
{
   Id = AuditRecordId.NewId(now.AddSeconds(10)),
   OccurredAtUtc = now.AddSeconds(10),
   EventCode = "api.key.rotated",
   EventVersion = 1,
   Category = "security",
   Severity = AuditSeverity.Security,
   ScopeType = "tenant",
   ScopeId = "tenant-1",
   ActorId = "u-secops",
   PayloadJson = "{}"
});

var deltaCheck = await reader.VerifyRangeFromCheckpointAsync(checkpoint!, hmacSigner);
Console.WriteLine($"  Checkpoint at seq={checkpoint!.UpToSequence.Value.ToString(CultureInfo.InvariantCulture)}; O(delta) verified={deltaCheck.VerifiedCount.ToString(CultureInfo.InvariantCulture)} new row(s), valid={deltaCheck.IsValid}");

Console.WriteLine();
Console.WriteLine("=== 6. Durable Master-KEK Crypto-Shredding ===");

await using (var inspectDb = await dbFactory.CreateDbContextAsync())
{
   var storedKey = await inspectDb.Set<AuditSubjectKeyEntity>().SingleAsync(k => k.SubjectId == "owner-acme");
   Console.WriteLine($"  Stored wrapped DEK length in SQLite: {storedKey.KeyBytes!.Length.ToString(CultureInfo.InvariantCulture)} bytes (12B nonce + 16B tag + 32B encrypted DEK)");
}

using var createDoc = JsonDocument.Parse(acmePage.Items[0].PayloadJson);
var encryptedOwner = createDoc.RootElement.GetProperty("changes").GetProperty("ownerFullName").GetProperty("after").GetString()!;

Console.WriteLine($"  Decrypted real SQLite ciphertext BEFORE shred: '{protector.Unprotect("OwnerFullName", encryptedOwner)}'");

keyStore.ShredSubject("owner-acme");

var acmeVerify = await reader.VerifyChainAsync(acmeScope);
Console.WriteLine($"  Decrypted real SQLite ciphertext AFTER shred:  '{protector.Unprotect("OwnerFullName", encryptedOwner)}'; chain valid={acmeVerify.IsValid}");

Console.WriteLine();
Console.WriteLine("=== 7. Retention Purge With Legal Hold ===");

var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(30) };
policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(30);
policy.SeverityRetention[AuditSeverity.Notice] = TimeSpan.FromDays(30);
policy.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);
policy.PlaceLegalHold(acmeScope);

var purged = await reader.PurgeExpiredAsync(policy, nowUtc: now.AddDays(60));
var acmeRemaining = await reader.CountAsync(new AuditQuery { ScopeType = "tenant", ScopeId = "acme" });
var securityRemaining = await reader.CountAsync(new AuditQuery { MinSeverity = AuditSeverity.Security });

Console.WriteLine($"  Purged {purged.ToString(CultureInfo.InvariantCulture)} expired rows; legal-held 'acme' kept={acmeRemaining.ToString(CultureInfo.InvariantCulture)}; Security kept={securityRemaining.ToString(CultureInfo.InvariantCulture)}.");
