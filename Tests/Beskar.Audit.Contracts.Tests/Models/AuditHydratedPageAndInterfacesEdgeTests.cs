using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Contracts.Tests.Helpers;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditHydratedPageAndInterfacesEdgeTests
{
   private static AuditRecord CreateRecord(int index)
   {
      var timestamp = new DateTimeOffset(2026, 6, 1, 0, 0, index, TimeSpan.Zero);

      return new AuditRecord
      {
         Id = AuditRecordId.NewId(timestamp),
         OccurredAtUtc = timestamp,
         EventCode = $"ev.{index}",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info
      };
   }

   [Test]
   public async Task AuditHydratedPageThrowsOnNullItemsOrNullResolved()
   {
      var resolved = new Dictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>>();

      await Assert.That(() => new AuditHydratedPage(null!, null, false, resolved)).Throws<ArgumentNullException>();
      await Assert.That(() => new AuditHydratedPage([], null, false, null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditHydratedPageTryResolveReturnsFalseForEmptyEntityTypeOrMissingId()
   {
      var resolved = new Dictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>>
      {
         ["user"] = new Dictionary<string, AuditResolvedEntity>
         {
            ["u-1"] = new AuditResolvedEntity { EntityType = "user", Id = "u-1", DisplayName = "Alice" }
         }
      };

      var page = new AuditHydratedPage([], null, false, resolved);

      await Assert.That(page.TryResolve(string.Empty, "u-1", out _)).IsFalse();
      await Assert.That(page.TryResolve("user", string.Empty, out _)).IsFalse();
      await Assert.That(page.TryResolve("user", "u-missing", out _)).IsFalse();
   }

   [Test]
   public async Task AuditSinkWriteBatchAsyncThrowsOnNullRecords()
   {
      IAuditSink sink = new SingleWriteOnlySink();

      await Assert.That(async () => await sink.WriteBatchAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditSinkWriteBatchAsyncHonorsAlreadyCancelledToken()
   {
      var sink = new SingleWriteOnlySink();
      IAuditSink contractSink = sink;
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await contractSink.WriteBatchAsync([CreateRecord(1)], cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(sink.Received.Count).IsEqualTo(0);
   }

   [Test]
   public async Task AuditSinkWriteBatchAsyncStopsOnMidBatchCancellation()
   {
      using var cts = new CancellationTokenSource();
      var sink = new CancellingAuditSink(cts, cancelAfterWrites: 1);
      IAuditSink contractSink = sink;

      await Assert.That(async () => await contractSink.WriteBatchAsync([CreateRecord(1), CreateRecord(2), CreateRecord(3)], cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(sink.Received.Count).IsEqualTo(1);
   }

   [Test]
   public async Task AuditEventDefaultExtractMetadataWithRedactorDelegatesToParameterlessOverload()
   {
      IAuditEvent<ContractSampleAuditEvent> ev = new ContractSampleAuditEvent { Secret = "val" };
      var redactor = new ContractPassthroughRedactor();

      var viaDefault = ev.ExtractMetadata(redactor);
      var direct = ev.ExtractMetadata();

      await Assert.That(viaDefault).IsEqualTo(direct);
   }

   [Test]
   public async Task AuditEventDefaultLocalizedFormatMessageDelegatesToDefaultFormatMessage()
   {
      IAuditEvent<ContractSampleAuditEvent> ev = new ContractSampleAuditEvent { Secret = "val" };
      var redactor = new ContractPassthroughRedactor();

      var localized = ev.FormatMessage("de-DE", redactor, isPersistedRead: true, revealPersonalData: false);
      var defaultMsg = ev.FormatMessage(redactor);

      await Assert.That(localized).IsEqualTo(defaultMsg);
      await Assert.That(localized).IsEqualTo("Sample:val");
   }
}
