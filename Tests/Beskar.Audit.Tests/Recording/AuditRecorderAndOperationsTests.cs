using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Recording;

public sealed class AuditRecorderAndOperationsTests
{
   [Test]
   public async Task RecorderStampsHashChainsExtraFieldsAmbientContextAndOperationTrees()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            HashChainMode = AuditHashChainMode.InRecorder,
            TimeProvider = clock,
            EnableTracing = true,
            DefaultLanguage = "de"
         },
         enrichers: [AuditAmbientContextEnricher.Instance],
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore());

      AuditOperationId operationId;
      AuditOperationSummary? completedSummary;

      using (AuditAmbientContext.Push(actorId: "u-mod", traceId: "trace-1", clientIp: "198.51.100.7"))
      {
         await using var op = recorder.BeginOperation("guild.reorg", "guild", "g-1", actorId: "u-mod");
         operationId = op.OperationId;
         op.AddDetail("batch", "42");

         var ev = new SampleCoreEvent("g-1", "u-mod", "u-member", "promoted");
         var rec = await recorder.RecordAsync(in ev, extraFields: static (ref AuditExtraFieldsWriter w) =>
         {
            w.Add("ticket", "INC-42");
         });

         await Assert.That(rec.Message).IsEqualTo("u-mod aktualisierte u-member: promoted");
         await Assert.That(rec.OperationId).IsEqualTo(operationId);
         await Assert.That(rec.TraceId).IsEqualTo("trace-1");
         await Assert.That(rec.ClientIp).IsEqualTo("198.51.100.7");
         await Assert.That(rec.TryGetExtraString("ticket", out var ticket)).IsTrue();
         await Assert.That(ticket).IsEqualTo("INC-42");

         clock.Advance(TimeSpan.FromSeconds(5));

         var before = new SampleCoreDiff("Old", 1, "a@b.com");
         var after = new SampleCoreDiff("New", 2, "a@b.com");
         var diffRec = await recorder.RecordDiffAsync("guild", "g-1", "u-mod", "u-member", in before, in after);

         await Assert.That(diffRec).IsNotNull();
         await Assert.That(diffRec!.OperationId).IsEqualTo(operationId);

         var noChange = await recorder.RecordDiffAsync("guild", "g-1", "u-mod", "u-member", in after, in after);
         await Assert.That(noChange).IsNull();

         var forcedUnchanged = await recorder.RecordDiffAsync("guild", "g-1", "u-mod", "u-member", in after, in after, recordWhenUnchanged: true);
         await Assert.That(forcedUnchanged).IsNotNull();

         await recorder.RecordRawAsync("guild.note", "guild", "g-1", "u-mod", "u-member", message: "done");
         op.MarkFailed("partial-timeout");
         completedSummary = await op.CompleteAsync();
         var repeatSummary = await op.CompleteAsync();

         await Assert.That(repeatSummary).IsEqualTo(completedSummary);
      }

      await Assert.That(completedSummary!.Status).IsEqualTo(AuditOperationStatus.Failed);
      await Assert.That(completedSummary.ChildEventCount).IsEqualTo(4);
      await Assert.That(completedSummary.FailureReason).IsEqualTo("partial-timeout");

      var verification = await sink.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsGreaterThanOrEqualTo(5);

      var tree = await sink.GetOperationTreeAsync(operationId);

      await Assert.That(tree).IsNotNull();
      await Assert.That(tree!.OperationId).IsEqualTo(operationId);
      await Assert.That(tree.Summary).IsNotNull();
      await Assert.That(tree.Summary!.EventCode).IsEqualTo("guild.reorg.failed");
      await Assert.That(tree.Summary.Severity).IsEqualTo(AuditSeverity.Warning);
      await Assert.That(tree.Children.Count).IsEqualTo(4);
   }

   [Test]
   public async Task NestedOperationsTrackParentSucceededCancelledAndExceptionFailureModes()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.Disabled
         },
         enrichers: [AuditAmbientContextEnricher.Instance]);

      AuditOperationId outerId;
      AuditOperationId innerId;
      AuditOperationId cancelledId;

      await using (var outer = recorder.BeginOperation("deploy.release", "env", "prod", actorId: "u-ops", category: "ops"))
      {
         outerId = outer.OperationId;

         await using (var inner = (AuditOperationScope)recorder.BeginOperation("deploy.migrate", "env", "prod", actorId: "u-ops"))
         {
            innerId = inner.OperationId;
            await Assert.That(inner.ParentOperationId).IsEqualTo(outerId);
            await recorder.RecordRawAsync("db.step", "env", "prod", "u-ops", message: "migrating");
            inner.MarkFailed(new InvalidOperationException("deadlock"));
         }

         await using (var cancelled = recorder.BeginOperation("deploy.warm", "env", "prod", actorId: "u-ops"))
         {
            cancelledId = cancelled.OperationId;
            cancelled.MarkCancelled();
         }
      }

      var outerTree = await sink.GetOperationTreeAsync(outerId, new AuditScopeKey("env", "prod"));
      var innerTree = await sink.GetOperationTreeAsync(innerId, new AuditScopeKey("env", "prod"));
      var cancelledTree = await sink.GetOperationTreeAsync(cancelledId, new AuditScopeKey("env", "prod"));

      await Assert.That(outerTree!.Summary!.EventCode).IsEqualTo("deploy.release.completed");
      await Assert.That(innerTree!.Summary!.EventCode).IsEqualTo("deploy.migrate.failed");
      await Assert.That(innerTree.Summary.Message!).Contains("InvalidOperationException: deadlock");
      await Assert.That(cancelledTree!.Summary!.EventCode).IsEqualTo("deploy.warm.cancelled");
   }
}
