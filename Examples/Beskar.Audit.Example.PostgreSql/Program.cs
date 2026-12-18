using System.Diagnostics;
using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Example.PostgreSql.Events;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.PostgreSql.DependencyInjection;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Audit.PostgreSql.Schema;
using Beskar.Audit.PostgreSql.Stores;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

// Demo connection string only — load credentials from a secret manager in production.
var customConnectionString = Environment.GetEnvironmentVariable("BESKAR_PG_CONNECTION");
var connectionString = customConnectionString
   ?? "Host=localhost;Port=5439;Database=beskar_audit;Username=beskar;Password=beskar_dev_password";

var allowSchemaReset = string.IsNullOrEmpty(customConnectionString)
   || string.Equals(Environment.GetEnvironmentVariable("BESKAR_PG_RESET_DEMO_SCHEMA"), "true", StringComparison.OrdinalIgnoreCase);

await using var dataSource = NpgsqlDataSource.Create(connectionString);

try
{
   await using var probeConn = await dataSource.OpenConnectionAsync();

   if (allowSchemaReset)
   {
      await using var resetCmd = new NpgsqlCommand("DROP SCHEMA IF EXISTS audit_demo CASCADE;", probeConn);
      await resetCmd.ExecuteNonQueryAsync();
   }
}
catch (Exception ex)
{
   Console.WriteLine("Could not connect to PostgreSQL on localhost:5439.");
   Console.WriteLine("Start the local container first: docker compose -f Examples/Beskar.Audit.Example.PostgreSql/docker-compose.yml up -d");
   Console.WriteLine($"Error: {ex.Message}");
   return;
}

var schemaOptions = new PostgresAuditSchemaOptions
{
   Schema = "audit_demo",
   EntriesTableName = "audit_logs",
   CheckpointsTableName = "audit_checkpoints",
   IndexProfile = PostgresAuditIndexProfile.HighThroughput,
   UseSnakeCaseColumnNames = true
};

Console.WriteLine("=== 1. Range-Partitioned PostgreSQL Schema & Monthly Partitions ===");

await PostgresAuditSchemaSql.EnsureSchemaAsync(dataSource, schemaOptions, partitioned: true);

var now = DateTimeOffset.UtcNow;
await PostgresAuditSchemaSql.EnsureMonthlyPartitionsAsync(
   dataSource,
   now.AddMonths(-1),
   monthsCount: 3,
   parentTableName: schemaOptions.EntriesTableName,
   schema: schemaOptions.Schema);

Console.WriteLine($"  Provisioned partitioned table '{schemaOptions.Schema}.{schemaOptions.EntriesTableName}' + 3 monthly partitions.");
Console.WriteLine($"  Binary COPY statement: {new PostgresAuditTableLayout(schemaOptions).EntryCopyCommand[..95]}...");

var copySink = new PostgresCopyAuditSink(dataSource, schemaOptions);
var services = new ServiceCollection();

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.PerShard)
   .AddShardedBufferedSink(copySink, o =>
   {
      o.ShardCount = 4;
      o.MaxBatchSize = 1_000;
      o.FlushInterval = TimeSpan.FromMilliseconds(50);
      o.AssignHashChainPerShard = true;
   })
   .AddPostgresReader(dataSource, o =>
   {
      o.Schema = schemaOptions.Schema;
      o.EntriesTableName = schemaOptions.EntriesTableName;
      o.CheckpointsTableName = schemaOptions.CheckpointsTableName;
      o.IndexProfile = schemaOptions.IndexProfile;
      o.UseSnakeCaseColumnNames = schemaOptions.UseSnakeCaseColumnNames;
   });

await using var provider = services.BuildServiceProvider();

var recorder = provider.GetRequiredService<IAuditRecorder>();
var reader = provider.GetRequiredService<PostgresAuditReader>();
var shardedSink = provider.GetServices<IAuditSink>().OfType<ShardedBufferedAuditSink>().Single();

Console.WriteLine();
Console.WriteLine("=== 2. Sharded Multi-Core Binary COPY Ingestion (10,000 Chained Events) ===");

const int TotalEvents = 10_000;
string[] realms = ["realm-1", "realm-2", "realm-3", "realm-4", "realm-5", "realm-6", "realm-7", "realm-8"];
string[] items = ["Beskar Ingot", "Darksaber Hilt", "Jetpack Fuel", "Vibroblade"];

var sw = Stopwatch.StartNew();

for (var i = 0; i < TotalEvents; i++)
{
   var realm = realms[i % realms.Length];
   var item = items[(i / realms.Length) % items.Length];
   var gold = 100L + (i % 500);

   await recorder.ForRealm(realm).PlayerTradeAsync(
      sellerId: "player-" + ((i % 200) + 1).ToString(CultureInfo.InvariantCulture),
      buyerId: "player-" + (((i + 37) % 200) + 1).ToString(CultureInfo.InvariantCulture),
      itemName: item,
      goldAmount: gold);
}

await shardedSink.FlushAsync();
sw.Stop();

var totalStored = await reader.CountAsync(new AuditQuery());
var eventsPerSec = TotalEvents / Math.Max(0.001, sw.Elapsed.TotalSeconds);

Console.WriteLine($"  Ingested {totalStored.ToString("N0", CultureInfo.InvariantCulture)} hash-chained events via binary COPY in {sw.Elapsed.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)} ms ({eventsPerSec.ToString("N0", CultureInfo.InvariantCulture)} events/sec).");

Console.WriteLine();
Console.WriteLine("=== 3. Keyset Cursor Pagination & Filtered Queries (Zero OFFSET Drift) ===");

var page1 = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "realm",
   ScopeId = "realm-1",
   SearchText = "Darksaber",
   SortDirection = AuditSortDirection.Descending,
   Limit = 3
});

var page2 = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "realm",
   ScopeId = "realm-1",
   SearchText = "Darksaber",
   SortDirection = AuditSortDirection.Descending,
   Cursor = page1.NextCursor,
   Limit = 3
});

Console.WriteLine($"  Page 1 count={page1.Items.Count.ToString(CultureInfo.InvariantCulture)}, hasMore={page1.HasMore}, sample: {page1.Items[0].Message}");
Console.WriteLine($"  Page 2 count={page2.Items.Count.ToString(CultureInfo.InvariantCulture)}, nextCursorPresent={page2.NextCursor.HasValue}, sample: {page2.Items[0].Message}");

Console.WriteLine();
Console.WriteLine("=== 4. Signed ECDSA P-256 Checkpoint + O(delta) Verification ===");

var realm1Scope = new AuditScopeKey("realm", "realm-1");
using var ecdsaSigner = new EcdsaAuditCheckpointSigner("pg-es256-2026");

var checkpoint = await reader.CreateAndStoreCheckpointAsync(realm1Scope, ecdsaSigner);

await recorder.ForRealm("realm-1").PlayerTradeAsync("player-1", "player-2", "Mythosaur Relic", 99_999);
await recorder.ForRealm("realm-1").PlayerTradeAsync("player-2", "player-3", "Mythosaur Relic", 120_000);
await shardedSink.FlushAsync();

var deltaSw = Stopwatch.StartNew();
var deltaResult = await reader.VerifyRangeFromCheckpointAsync(checkpoint!, ecdsaSigner);
deltaSw.Stop();

var fullCheck = await reader.VerifyChainWithLatestCheckpointAsync(realm1Scope, ecdsaSigner);

Console.WriteLine($"  Checkpoint seq={checkpoint!.UpToSequence.Value.ToString(CultureInfo.InvariantCulture)}; O(delta) verified={deltaResult.VerifiedCount.ToString(CultureInfo.InvariantCulture)} new row(s) in {deltaSw.Elapsed.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)} ms (valid={deltaResult.IsValid}).");
Console.WriteLine($"  Full chain + checkpoint check: valid={fullCheck.IsValid}, totalVerified={fullCheck.VerifiedCount.ToString(CultureInfo.InvariantCulture)}.");

Console.WriteLine();
Console.WriteLine("=== 5. Retention Purge With Legal Hold & O(1) Partition Drop DDL ===");

var retention = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(30) };
retention.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(30);
retention.PlaceLegalHold(realm1Scope);

var purged = await reader.PurgeExpiredAsync(retention, nowUtc: now.AddDays(45));
var realm1Kept = await reader.CountAsync(new AuditQuery { ScopeType = "realm", ScopeId = "realm-1" });
var dropDdl = PostgresAuditSchemaSql.BuildDropMonthlyPartitionSql(
   now.AddMonths(-1).Year,
   now.AddMonths(-1).Month,
   schemaOptions.EntriesTableName,
   schemaOptions.Schema);

Console.WriteLine($"  Purged {purged.ToString("N0", CultureInfo.InvariantCulture)} expired rows across unprotected realms; legal-held 'realm-1' kept={realm1Kept.ToString("N0", CultureInfo.InvariantCulture)}.");
Console.WriteLine($"  Instant O(1) partition drop DDL: {dropDdl}");
