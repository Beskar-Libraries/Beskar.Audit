using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Enums;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Configuration;

public sealed class ModelConfigurationAndEntityTests
{
   [Test]
   public async Task ConfigureBeskarAuditAppliesIndexProfilesCustomTableNamesAndSchemas()
   {
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .ReplaceService<IModelCacheKeyFactory, TestModelCacheKeyFactory>()
         .Options;

      await using var fullDb = new TestAuditDbContext(
         options,
         o =>
         {
            o.IndexProfile = AuditIndexProfile.Full;
            o.Schema = "audit_schema";
            o.EntriesTableName = "custom_entries";
            o.ScopeHeadsTableName = "custom_heads";
            o.OutboxTableName = "custom_outbox";
            o.CheckpointsTableName = "custom_checkpoints";
            o.SubjectKeysTableName = "custom_keys";
         },
         modelCacheKey: "full-custom");

      await using var highThroughputDb = new TestAuditDbContext(
         options,
         o => o.IndexProfile = AuditIndexProfile.HighThroughput,
         modelCacheKey: "high-throughput");

      await using var minimalDb = new TestAuditDbContext(
         options,
         o => o.IndexProfile = AuditIndexProfile.Minimal,
         modelCacheKey: "minimal");

      var fullEntryType = fullDb.Model.FindEntityType(typeof(AuditEntryEntity))!;
      var highEntryType = highThroughputDb.Model.FindEntityType(typeof(AuditEntryEntity))!;
      var minimalEntryType = minimalDb.Model.FindEntityType(typeof(AuditEntryEntity))!;

      await Assert.That(fullEntryType.GetTableName()).IsEqualTo("custom_entries");
      await Assert.That(fullEntryType.GetSchema()).IsEqualTo("audit_schema");
      await Assert.That(fullDb.Model.FindEntityType(typeof(AuditScopeHeadEntity))!.GetTableName()).IsEqualTo("custom_heads");
      await Assert.That(fullDb.Model.FindEntityType(typeof(AuditOutboxEntity))!.GetTableName()).IsEqualTo("custom_outbox");
      await Assert.That(fullDb.Model.FindEntityType(typeof(AuditCheckpointEntity))!.GetTableName()).IsEqualTo("custom_checkpoints");
      await Assert.That(fullDb.Model.FindEntityType(typeof(AuditSubjectKeyEntity))!.GetTableName()).IsEqualTo("custom_keys");

      var fullIndexes = fullEntryType.GetIndexes().Count();
      var highIndexes = highEntryType.GetIndexes().Count();
      var minimalIndexes = minimalEntryType.GetIndexes().Count();

      await Assert.That(fullIndexes).IsGreaterThan(highIndexes);
      await Assert.That(highIndexes).IsGreaterThan(minimalIndexes);
      await Assert.That(minimalIndexes).IsGreaterThanOrEqualTo(1);
   }

   [Test]
   public async Task AuditEntitiesRoundTripAllFieldsGlobalScopesAndInvalidEnumFallbacks()
   {
      var clock = new DeterministicTimeProvider();
      var now = clock.GetUtcNow();
      var opId = AuditOperationId.NewId(now);
      var prevHash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);
      var hash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture);

      var original = TestRecordFactory.Create(
         now,
         eventCode: "billing.charge",
         category: "billing",
         severity: AuditSeverity.Security,
         scopeType: "tenant",
         scopeId: "t-9",
         actorId: "u-1",
         targetId: "inv-5",
         subjectId: "sub-5",
         message: "Charged invoice",
         payloadJson: """{"total":99}""",
         extraJson: """{"region":"eu"}""",
         traceId: "trace-1",
         correlationId: "corr-1",
         operationId: opId,
         clientIp: "198.51.100.3",
         userAgent: "Beskar/11",
         scopeSequence: new AuditSequenceNumber(12),
         previousHash: prevHash,
         hash: hash);

      var entryEntity = AuditEntryEntity.FromRecord(original);
      var roundTripped = entryEntity.ToRecord();

      await Assert.That(roundTripped.Id).IsEqualTo(original.Id);
      await Assert.That(roundTripped.OccurredAtUtc).IsEqualTo(original.OccurredAtUtc);
      await Assert.That(roundTripped.EventCode).IsEqualTo("billing.charge");
      await Assert.That(roundTripped.Severity).IsEqualTo(AuditSeverity.Security);
      await Assert.That(roundTripped.SubjectId).IsEqualTo("sub-5");
      await Assert.That(roundTripped.OperationId).IsEqualTo(opId);
      await Assert.That(roundTripped.ScopeSequence).IsEqualTo(new AuditSequenceNumber(12));
      await Assert.That(roundTripped.PreviousHash).IsEqualTo(prevHash);
      await Assert.That(roundTripped.Hash).IsEqualTo(hash);

      entryEntity.Severity = 250;
      await Assert.That(entryEntity.ToRecord().Severity).IsEqualTo(AuditSeverity.Info);

      var globalCp = new AuditCheckpoint(
         AuditCheckpointId.NewId(now),
         AuditScopeKey.Global,
         new AuditSequenceNumber(4),
         hash,
         now,
         "k-global",
         AuditCheckpointAlgorithm.EcdsaP256,
         "AQID");

      var cpEntity = AuditCheckpointEntity.FromCheckpoint(globalCp);
      var restoredCp = cpEntity.ToCheckpoint();

      await Assert.That(restoredCp.Scope).IsEqualTo(AuditScopeKey.Global);
      await Assert.That(restoredCp.Algorithm).IsEqualTo(AuditCheckpointAlgorithm.EcdsaP256);
      await Assert.That(restoredCp.HeadHash).IsEqualTo(hash);

      cpEntity.Algorithm = "UnknownAlg";
      await Assert.That(cpEntity.ToCheckpoint().Algorithm).IsEqualTo(AuditCheckpointAlgorithm.HmacSha256);
   }
}
