using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Stores;

public sealed class EfCoreReaderChainAndPurgeTests
{
   [Test]
   public async Task VerifyChainSupportsGlobalScopeAndDetectsTampering()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("global-scope-secret-key-32bytes!", "k-global");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), scopeType: null, scopeId: null, eventCode: "global.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: null, scopeId: null, eventCode: "global.2"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "g-other", eventCode: "scoped.1")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var validResult = await reader.VerifyChainAsync(AuditScopeKey.Global);

      await Assert.That(validResult.IsValid).IsTrue();
      await Assert.That(validResult.VerifiedCount).IsEqualTo(2);

      var cp = await reader.CreateAndStoreCheckpointAsync(AuditScopeKey.Global, signer);
      await Assert.That(cp).IsNotNull();
      await Assert.That(cp!.Scope).IsEqualTo(AuditScopeKey.Global);
      await Assert.That(cp.UpToSequence).IsEqualTo(new AuditSequenceNumber(2));

      var loadedLatest = await reader.GetLatestCheckpointAsync(AuditScopeKey.Global);
      await Assert.That(loadedLatest!.Id).IsEqualTo(cp.Id);
      await Assert.That(loadedLatest.Scope).IsEqualTo(AuditScopeKey.Global);

      var allGlobalCps = new List<AuditCheckpoint>();
      await foreach (var item in reader.GetCheckpointsAsync(AuditScopeKey.Global))
      {
         allGlobalCps.Add(item);
      }

      await Assert.That(allGlobalCps.Count).IsEqualTo(1);

      await using (var tamperDb = factory.CreateDbContext())
      {
         var row = await tamperDb.Set<AuditEntryEntity>().FirstAsync(e => e.EventCode == "global.2");
         row.Message = "tampered";
         await tamperDb.SaveChangesAsync();
      }

      var tampered = await reader.VerifyChainAsync(AuditScopeKey.Global);
      await Assert.That(tampered.IsValid).IsFalse();
      await Assert.That(tampered.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
   }

   [Test]
   public async Task VerifyChainSupportsUntypedScopeIsolatedFromGlobalAndTypedScopes()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("untyped-scope-secret-key-32bytes", "k-untyped");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), scopeType: null, scopeId: "shared-id", eventCode: "untyped.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: null, scopeId: "shared-id", eventCode: "untyped.2"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "shared-id", eventCode: "typed.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), scopeType: null, scopeId: null, eventCode: "global.1")
      ]);

      var untypedScope = new AuditScopeKey(null, "shared-id");
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);

      var untypedResult = await reader.VerifyChainAsync(untypedScope);
      await Assert.That(untypedResult.IsValid).IsTrue();
      await Assert.That(untypedResult.VerifiedCount).IsEqualTo(2);

      var cp = await reader.CreateAndStoreCheckpointAsync(untypedScope, signer);
      await Assert.That(cp).IsNotNull();
      await Assert.That(cp!.Scope).IsEqualTo(untypedScope);

      var fetched = await reader.GetLatestCheckpointAsync(untypedScope);
      await Assert.That(fetched!.Scope).IsEqualTo(untypedScope);
   }

   [Test]
   public async Task VerifyChainOnEmptyScopeSucceedsWithoutCheckpointAndFailsWithCheckpoint()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("empty-scope-secret-key-32bytes!!", "k-empty");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var emptyScope = new AuditScopeKey("guild", "g-empty");

      var validEmpty = await reader.VerifyChainAsync(emptyScope);
      await Assert.That(validEmpty.IsValid).IsTrue();
      await Assert.That(validEmpty.VerifiedCount).IsEqualTo(0);

      var expectedCp = AuditChainVerifier.CreateCheckpoint(
         emptyScope,
         AuditSequenceNumber.First,
         AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture),
         signer,
         hasher,
         clock.GetUtcNow());

      var failedEmpty = await reader.VerifyChainAsync(emptyScope, expectedCp, signer);
      await Assert.That(failedEmpty.IsValid).IsFalse();
      await Assert.That(failedEmpty.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyChainRejectsScopeMismatchedExpectedCheckpoint()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("mismatch-scope-secret-key-32byte", "k-mis");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-1", eventCode: "ev.1"));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var otherScopeCp = AuditChainVerifier.CreateCheckpoint(
         new AuditScopeKey("guild", "g-other"),
         AuditSequenceNumber.First,
         AuditHash.Parse(new string('c', 64), CultureInfo.InvariantCulture),
         signer,
         hasher,
         clock.GetUtcNow());

      var result = await reader.VerifyChainAsync(new AuditScopeKey("guild", "g-1"), otherScopeCp, signer);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyRangeFromCheckpointSupportsValidEndCheckpointAndAnchorPrecedingRange()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("range-checkpoint-secret-32bytes!", "k-range");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      var scope = new AuditScopeKey("guild", "g-range");
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-range", eventCode: "r.1"));
      var cp1 = (await reader.CreateAndStoreCheckpointAsync(scope, signer))!;

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: "guild", scopeId: "g-range", eventCode: "r.2"));
      var cp2 = (await reader.CreateAndStoreCheckpointAsync(scope, signer))!;

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), scopeType: "guild", scopeId: "g-range", eventCode: "r.3"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(3), scopeType: "guild", scopeId: "g-range", eventCode: "r.4"));
      var cp4 = (await reader.CreateAndStoreCheckpointAsync(scope, signer))!;

      var validRangeWithEnd = await reader.VerifyRangeFromCheckpointAsync(cp2, signer, endCheckpoint: cp4);
      await Assert.That(validRangeWithEnd.IsValid).IsTrue();
      await Assert.That(validRangeWithEnd.VerifiedCount).IsEqualTo(2);
      await Assert.That(validRangeWithEnd.LastVerifiedSequence).IsEqualTo(new AuditSequenceNumber(4));

      var matchingAnchorEnd = await reader.VerifyRangeFromCheckpointAsync(cp2, signer, endCheckpoint: cp2);
      await Assert.That(matchingAnchorEnd.IsValid).IsTrue();
      await Assert.That(matchingAnchorEnd.VerifiedCount).IsEqualTo(2);

      var earlierEndMismatch = await reader.VerifyRangeFromCheckpointAsync(cp2, signer, endCheckpoint: cp1);
      await Assert.That(earlierEndMismatch.IsValid).IsFalse();
      await Assert.That(earlierEndMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      var wrongHashSameSeqAnchor = AuditChainVerifier.CreateCheckpoint(
         scope,
         cp2.UpToSequence,
         AuditHash.Parse(new string('d', 64), CultureInfo.InvariantCulture),
         signer,
         hasher,
         clock.GetUtcNow());

      var wrongAnchorHash = await reader.VerifyRangeFromCheckpointAsync(cp2, signer, endCheckpoint: wrongHashSameSeqAnchor);
      await Assert.That(wrongAnchorHash.IsValid).IsFalse();
      await Assert.That(wrongAnchorHash.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);
   }

   [Test]
   public async Task VerifyChainWithLatestCheckpointSucceedsWhenNoCheckpointExists()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("no-checkpoint-secret-key-32bytes", "k-none");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-nocp", eventCode: "nc.1"),
         TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), scopeType: "guild", scopeId: "g-nocp", eventCode: "nc.2")
      ]);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var scope = new AuditScopeKey("guild", "g-nocp");

      await Assert.That(await reader.GetLatestCheckpointAsync(scope)).IsNull();

      var result = await reader.VerifyChainWithLatestCheckpointAsync(scope, signer);
      await Assert.That(result.IsValid).IsTrue();
      await Assert.That(result.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task CreateAndStoreCheckpointFallsBackToHashedEntryCountWhenLatestSequenceIsZero()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("seq-zero-fallback-secret-32bytes", "k-zero");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var t0 = clock.GetUtcNow();
      var hash1 = AuditHash.Parse(new string('1', 64), CultureInfo.InvariantCulture);
      var hash2 = AuditHash.Parse(new string('2', 64), CultureInfo.InvariantCulture);

      await using (var db = factory.CreateDbContext())
      {
         db.Set<AuditEntryEntity>().AddRange(
            AuditEntryEntity.FromRecord(TestRecordFactory.Create(
               t0,
               scopeType: "guild",
               scopeId: "g-zero",
               eventCode: "z.1",
               scopeSequence: AuditSequenceNumber.Genesis,
               hash: hash1)),
            AuditEntryEntity.FromRecord(TestRecordFactory.Create(
               t0.AddSeconds(5),
               scopeType: "guild",
               scopeId: "g-zero",
               eventCode: "z.2",
               scopeSequence: AuditSequenceNumber.Genesis,
               hash: hash2)));

         await db.SaveChangesAsync();
      }

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var cp = await reader.CreateAndStoreCheckpointAsync(new AuditScopeKey("guild", "g-zero"), signer);

      await Assert.That(cp).IsNotNull();
      await Assert.That(cp!.UpToSequence).IsEqualTo(new AuditSequenceNumber(2));
      await Assert.That(cp.HeadHash).IsEqualTo(hash2);
   }

   [Test]
   public async Task CreateAndStoreCheckpointReturnsNullWhenEntriesLackValidHashes()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("invalid-hash-cp-secret-32bytes!!", "k-bad");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);

      await using (var db = factory.CreateDbContext())
      {
         var entity = AuditEntryEntity.FromRecord(TestRecordFactory.Create(
            clock.GetUtcNow(),
            scopeType: "guild",
            scopeId: "g-badhash",
            eventCode: "bad.hash"));
         entity.Hash = "not-valid-hex";

         db.Set<AuditEntryEntity>().Add(entity);
         await db.SaveChangesAsync();
      }

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var cp = await reader.CreateAndStoreCheckpointAsync(new AuditScopeKey("guild", "g-badhash"), signer);

      await Assert.That(cp).IsNull();
   }

   [Test]
   public async Task PurgeExpiredCategoryOverrideDeletesExpiredCategoryRowsCaseInsensitively()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "cat.del.1", category: "Analytics", severity: AuditSeverity.Security),
         TestRecordFactory.Create(now.AddDays(-2), eventCode: "cat.keep.fresh", category: "analytics", severity: AuditSeverity.Security),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "other.keep", category: "security", severity: AuditSeverity.Security)
      ]);

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(365) };
      policy.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);
      policy.CategoryRetention["ANALYTICS"] = TimeSpan.FromDays(5);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var purged = await reader.PurgeExpiredAsync(policy, nowUtc: null);

      await Assert.That(purged).IsEqualTo(1);

      var remaining = (await reader.QueryPageAsync(new AuditQuery { SortDirection = AuditSortDirection.Ascending })).Items;
      await Assert.That(remaining.Select(static r => r.EventCode).SequenceEqual(["other.keep", "cat.keep.fresh"])).IsTrue();
   }

   [Test]
   public async Task PurgeExpiredPreservesRecordAtExactCutoffTicksAndDeletesOneTickEarlier()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var ttl = TimeSpan.FromDays(7);
      var cutoff = now - ttl;
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(cutoff.AddTicks(-1), eventCode: "expired.before", severity: AuditSeverity.Info),
         TestRecordFactory.Create(cutoff, eventCode: "preserved.exact", severity: AuditSeverity.Info),
         TestRecordFactory.Create(cutoff.AddTicks(1), eventCode: "preserved.after", severity: AuditSeverity.Info)
      ]);

      var policy = new AuditRetentionPolicy { DefaultRetention = ttl };
      policy.SeverityRetention[AuditSeverity.Info] = ttl;

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var purged = await reader.PurgeExpiredAsync(policy);

      await Assert.That(purged).IsEqualTo(1);

      var remaining = (await reader.QueryPageAsync(new AuditQuery { SortDirection = AuditSortDirection.Ascending })).Items;
      await Assert.That(remaining.Select(static r => r.EventCode).SequenceEqual(["preserved.exact", "preserved.after"])).IsTrue();
   }

   [Test]
   public async Task PurgeExpiredGuardsZeroNegativeAndUnderflowingRetentionDurations()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(now.AddDays(-100), eventCode: "guard.zero", category: "zero-cat", severity: AuditSeverity.Trace),
         TestRecordFactory.Create(now.AddDays(-100), eventCode: "guard.neg", category: "neg-cat", severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-100), eventCode: "guard.underflow", category: "underflow-cat", severity: AuditSeverity.Warning)
      ]);

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.Zero };
      policy.SeverityRetention[AuditSeverity.Trace] = TimeSpan.Zero;
      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(-10);
      policy.SeverityRetention[AuditSeverity.Warning] = TimeSpan.FromDays(365 * 3000);
      policy.CategoryRetention["zero-cat"] = TimeSpan.Zero;
      policy.CategoryRetention["neg-cat"] = TimeSpan.FromSeconds(-1);
      policy.CategoryRetention["underflow-cat"] = TimeSpan.FromDays(365 * 3000);

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var purged = await reader.PurgeExpiredAsync(policy, now);

      await Assert.That(purged).IsEqualTo(0);
      await Assert.That(await reader.CountAsync(new AuditQuery())).IsEqualTo(3);
   }

   [Test]
   public async Task PurgeExpiredWithTypedLegalHoldStillDeletesUnheldGlobalAndUntypedRecords()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "held.typed", scopeType: "guild", scopeId: "g-held", severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "unheld.global", scopeType: null, scopeId: null, severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "unheld.untyped", scopeType: null, scopeId: "u-1", severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "unheld.typed", scopeType: "guild", scopeId: "g-other", severity: AuditSeverity.Info)
      ]);

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(1) };
      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
      policy.PlaceLegalHold(new AuditScopeKey("guild", "g-held"));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var purged = await reader.PurgeExpiredAsync(policy, now);

      await Assert.That(purged).IsEqualTo(3);

      var remaining = (await reader.QueryPageAsync(new AuditQuery())).Items;
      await Assert.That(remaining.Single().EventCode).IsEqualTo("held.typed");
   }

   [Test]
   public async Task PurgeExpiredWithUntypedLegalHoldStillDeletesUnheldGlobalAndTypedRecords()
   {
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new DeterministicTimeProvider(now);

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(factory);

      await sink.WriteBatchAsync(
      [
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "held.untyped", scopeType: null, scopeId: "u-held", severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "unheld.global", scopeType: null, scopeId: null, severity: AuditSeverity.Info),
         TestRecordFactory.Create(now.AddDays(-10), eventCode: "unheld.typed", scopeType: "guild", scopeId: "u-held", severity: AuditSeverity.Info)
      ]);

      var policy = new AuditRetentionPolicy { DefaultRetention = TimeSpan.FromDays(1) };
      policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
      policy.PlaceLegalHold(new AuditScopeKey(null, "u-held"));

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, timeProvider: clock);
      var purged = await reader.PurgeExpiredAsync(policy, now);

      await Assert.That(purged).IsEqualTo(2);

      var remaining = (await reader.QueryPageAsync(new AuditQuery())).Items;
      await Assert.That(remaining.Single().EventCode).IsEqualTo("held.untyped");
   }

   [Test]
   [Arguments("")]
   [Arguments("%%%not-base64%%%")]
   [Arguments("AAAA")]
   public async Task VerifyChainRejectsMalformedOrInvalidCheckpointSignatureBase64(string badSignatureBase64)
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("sig-edge-secret-key-32bytes!!!!!", "k-sig");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-sig", eventCode: "sig.1"));

      var scope = new AuditScopeKey("guild", "g-sig");
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var validCp = (await reader.CreateAndStoreCheckpointAsync(scope, signer))!;

      var forgedCp = new AuditCheckpoint(
         validCp.Id,
         validCp.Scope,
         validCp.UpToSequence,
         validCp.HeadHash,
         validCp.SignedAtUtc,
         validCp.KeyId,
         validCp.Algorithm,
         badSignatureBase64);

      var result = await reader.VerifyChainAsync(scope, forgedCp, signer);

      await Assert.That(result.IsValid).IsFalse();
      await Assert.That(result.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);
   }

   [Test]
   public async Task VerifyChainRejectsCheckpointAlgorithmMismatchAndOversizedSignature()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("alg-edge-secret-key-32bytes!!!!!", "k-alg");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableTransactionalHashChain = true },
         hasher,
         clock);

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), scopeType: "guild", scopeId: "g-alg", eventCode: "alg.1"));

      var scope = new AuditScopeKey("guild", "g-alg");
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var validCp = (await reader.CreateAndStoreCheckpointAsync(scope, signer))!;

      var wrongAlgCp = new AuditCheckpoint(
         validCp.Id,
         validCp.Scope,
         validCp.UpToSequence,
         validCp.HeadHash,
         validCp.SignedAtUtc,
         validCp.KeyId,
         AuditCheckpointAlgorithm.EcdsaP256,
         validCp.SignatureBase64);

      var pooledSizeSigCp = new AuditCheckpoint(
         validCp.Id,
         validCp.Scope,
         validCp.UpToSequence,
         validCp.HeadHash,
         validCp.SignedAtUtc,
         validCp.KeyId,
         validCp.Algorithm,
         Convert.ToBase64String(new byte[200]));

      var oversizedSigCp = new AuditCheckpoint(
         validCp.Id,
         validCp.Scope,
         validCp.UpToSequence,
         validCp.HeadHash,
         validCp.SignedAtUtc,
         validCp.KeyId,
         validCp.Algorithm,
         new string('A', 65540));

      await Assert.That((await reader.VerifyChainAsync(scope, wrongAlgCp, signer)).FailureReason)
         .IsEqualTo(AuditChainFailureReason.InvalidSignature);
      await Assert.That((await reader.VerifyChainAsync(scope, pooledSizeSigCp, signer)).FailureReason)
         .IsEqualTo(AuditChainFailureReason.InvalidSignature);
      await Assert.That((await reader.VerifyChainAsync(scope, oversizedSigCp, signer)).FailureReason)
         .IsEqualTo(AuditChainFailureReason.InvalidSignature);
   }

   [Test]
   public async Task ReaderConstructorAndMethodNullArgumentsThrowArgumentNullException()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var factory = await CreateFactoryAsync(connection);
      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory);
      using var signer = new HmacAuditCheckpointSigner("null-guard-secret-key-32bytes!!!", "k-null");

      await Assert.That(() => new EfCoreAuditReader<TestAuditDbContext>((TestAuditDbContext)null!))
         .Throws<ArgumentNullException>();
      await Assert.That(() => new EfCoreAuditReader<TestAuditDbContext>((IDbContextFactory<TestAuditDbContext>)null!))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.CountAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.QueryPageAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.PurgeExpiredAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.SaveCheckpointAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.CreateAndStoreCheckpointAsync(AuditScopeKey.Global, null!))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.VerifyChainWithLatestCheckpointAsync(AuditScopeKey.Global, null!))
         .Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.VerifyRangeFromCheckpointAsync(null!, signer))
         .Throws<ArgumentNullException>();
   }

   private static async ValueTask<IDbContextFactory<TestAuditDbContext>> CreateFactoryAsync(SqliteConnection connection)
   {
      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using var init = factory.CreateDbContext();
      await init.Database.EnsureCreatedAsync();

      return factory;
   }
}
