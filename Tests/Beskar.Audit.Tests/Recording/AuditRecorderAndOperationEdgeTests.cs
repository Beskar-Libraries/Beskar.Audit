using System.Diagnostics;
using System.Globalization;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Recording;

public sealed class AuditRecorderAndOperationEdgeTests
{
   [Test]
   public async Task RecordAsyncAppliesSeverityOverrideAndUsesDefaultFormatterWhenDefaultLanguageIsNull()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new DeterministicTimeProvider(),
            DefaultLanguage = null
         });

      var ev = new SampleCoreEvent("g-1", "actor-1", "target-1", "hello");
      var record = await recorder.RecordAsync(in ev, severityOverride: AuditSeverity.Critical);

      await Assert.That(record.Severity).IsEqualTo(AuditSeverity.Critical);
      await Assert.That(record.Message).IsEqualTo("actor-1 updated target-1: hello");
   }

   [Test]
   public async Task RecordAsyncProtectsPersonalDataWhenProtectorConfigured()
   {
      var sink = new InMemoryAuditSink();
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() },
         personalDataProtector: protector);

      var ev = new SamplePersonalDataEvent("t-1", "actor-1", "sub-1", "secret@example.com", "Secret User", "pro");
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("secret@example.com");
      await Assert.That(record.TryReadPayload<SamplePersonalDataEvent>(out var parsed, protector: protector)).IsTrue();
      await Assert.That(parsed.Email).IsEqualTo("secret@example.com");
      await Assert.That(parsed.FullName).IsEqualTo("Secret User");
   }

   [Test]
   public async Task RecordDiffAsyncAppliesExtraFieldsCustomMessageAndSubjectFallbacks()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      var before = new SampleCoreDiff("A", 1, "a@b.com");
      var after = new SampleCoreDiff("B", 2, "a@b.com");

      var explicitSubject = await recorder.RecordDiffAsync(
         null,
         "g-1",
         "actor-1",
         "target-1",
         in before,
         in after,
         extraFields: static (ref AuditExtraFieldsWriter w) => w.Add("ticket", "T-99"),
         message: "Custom diff summary",
         subjectId: "explicit-sub");

      await Assert.That(explicitSubject).IsNotNull();
      await Assert.That(explicitSubject!.ScopeType).IsEqualTo("guild");
      await Assert.That(explicitSubject.SubjectId).IsEqualTo("explicit-sub");
      await Assert.That(explicitSubject.Message).IsEqualTo("Custom diff summary");
      await Assert.That(explicitSubject.TryGetExtraString("ticket", out var ticket)).IsTrue();
      await Assert.That(ticket).IsEqualTo("T-99");

      var targetFallback = await recorder.RecordDiffAsync("guild", "g-1", "actor-1", "target-2", in before, in after);
      var actorFallback = await recorder.RecordDiffAsync("guild", "g-1", "actor-3", null, in before, in after);

      await Assert.That(targetFallback!.SubjectId).IsEqualTo("target-2");
      await Assert.That(actorFallback!.SubjectId).IsEqualTo("actor-3");
   }

   [Test]
   public async Task RecordRawAsyncHandlesNoDotEventCodeEmptyFieldsAndExplicitCategory()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      var noDot = await recorder.RecordRawAsync(
         "heartbeat",
         fields: static (ref AuditExtraFieldsWriter _) => { });

      await Assert.That(noDot.Category).IsEqualTo("heartbeat");
      await Assert.That(noDot.ScopeType).IsEqualTo("heartbeat");
      await Assert.That(noDot.PayloadJson).IsEqualTo("{}");

      var explicitCat = await recorder.RecordRawAsync("ops.check", category: "custom-cat");

      await Assert.That(explicitCat.Category).IsEqualTo("custom-cat");
      await Assert.That(explicitCat.ScopeType).IsEqualTo("custom-cat");
      await Assert.That(async () => await recorder.RecordRawAsync("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task ExplicitEnricherTakesPrecedenceOverAmbientContext()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() },
         enrichers: [new StaticContextEnricher("corr-enricher", "Agent/Enricher")]);

      using (AuditAmbientContext.Push(
         actorId: "ambient-actor",
         correlationId: "corr-ambient",
         userAgent: "Agent/Ambient",
         clientIp: "198.51.100.4"))
      {
         var record = await recorder.RecordRawAsync("ctx.precedence", "tenant", "t-1");

         await Assert.That(record.CorrelationId).IsEqualTo("corr-enricher");
         await Assert.That(record.UserAgent).IsEqualTo("Agent/Enricher");
         await Assert.That(record.ActorId).IsEqualTo("ambient-actor");
         await Assert.That(record.ClientIp).IsEqualTo("198.51.100.4");
      }
   }

   [Test]
   public async Task AuditAmbientContextEnricherFallsBackToActivityCurrentTraceId()
   {
      using var activity = new Activity("test.trace.activity");
      activity.SetIdFormat(ActivityIdFormat.W3C);
      activity.Start();

      var expectedTraceId = activity.TraceId.ToString();
      AuditContextData data = default;
      AuditAmbientContextEnricher.Instance.Enrich(ref data);

      await Assert.That(data.TraceId).IsEqualTo(expectedTraceId);

      using (AuditAmbientContext.Push(traceId: "explicit-ambient-trace"))
      {
         AuditContextData withAmbient = default;
         AuditAmbientContextEnricher.Instance.Enrich(ref withAmbient);

         await Assert.That(withAmbient.TraceId).IsEqualTo("explicit-ambient-trace");
      }
   }

   [Test]
   public async Task OperationScopeIgnoresMutationsAfterCompletionStarts()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      var op = (AuditOperationScope)recorder.BeginOperation("immutable.op", "tenant", "t-1", "actor-1");
      op.AddDetail("before", "1");

      var summary = await op.CompleteAsync();

      op.AddDetail("after", "2");
      op.MarkFailed("too-late");
      op.MarkFailed(new InvalidOperationException("also-late"));
      op.MarkCancelled();

      await Assert.That(summary.Status).IsEqualTo(AuditOperationStatus.Succeeded);
      await Assert.That(op.Status).IsEqualTo(AuditOperationStatus.Succeeded);
      await Assert.That(op.SummaryRecord).IsNotNull();
      await Assert.That(op.SummaryRecord!.PayloadJson).Contains("detail_before");
      await Assert.That(op.SummaryRecord.PayloadJson).DoesNotContain("detail_after");
   }

   [Test]
   public async Task OperationScopeMarkFailedPreservesCriticalAndSecuritySeverity()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      await using (var criticalOp = recorder.BeginOperation("crit.op", "tenant", "t-1", severity: AuditSeverity.Critical))
      {
         criticalOp.MarkFailed("boom");
         await criticalOp.CompleteAsync();
         await Assert.That(criticalOp.SummaryRecord!.Severity).IsEqualTo(AuditSeverity.Critical);
      }

      await using (var securityOp = recorder.BeginOperation("sec.op", "tenant", "t-1", severity: AuditSeverity.Security))
      {
         securityOp.MarkFailed("breach");
         await securityOp.CompleteAsync();
         await Assert.That(securityOp.SummaryRecord!.Severity).IsEqualTo(AuditSeverity.Security);
      }
   }

   [Test]
   public async Task OperationScopePropagatesSinkFailureAndRestoresAmbientContext()
   {
      var failingSink = new CustomCallbackSink(onWrite: static (_, _) => throw new IOException("summary write failed"));
      var recorder = new AuditRecorder(failingSink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      var op = recorder.BeginOperation("fail.complete", "tenant", "t-1", "actor-1");

      await Assert.That(AuditAmbientContext.HasActiveScope).IsTrue();

      IOException? completeError = null;

      try
      {
         await op.CompleteAsync();
      }
      catch (IOException ex)
      {
         completeError = ex;
      }

      await Assert.That(completeError).IsNotNull();
      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();
      await Assert.That(async () => await op.DisposeAsync()).Throws<IOException>();
   }

   [Test]
   public async Task OperationScopePropagatesCancellationDuringCompleteAsyncAndRestoresAmbientContext()
   {
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var sink = new CustomCallbackSink(onWrite: static (_, ct) =>
      {
         ct.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      var op = recorder.BeginOperation("cancel.complete", "tenant", "t-1", "actor-1");

      OperationCanceledException? cancelError = null;

      try
      {
         await op.CompleteAsync(cts.Token);
      }
      catch (OperationCanceledException ex)
      {
         cancelError = ex;
      }

      await Assert.That(cancelError).IsNotNull();
      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();
   }

   [Test]
   public async Task OperationScopeValidatesArguments()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new DeterministicTimeProvider() });

      await Assert.That(() => recorder.BeginOperation("   ")).Throws<ArgumentException>();

      await using var op = (AuditOperationScope)recorder.BeginOperation("valid.op");

      await Assert.That(() => op.AddDetail("   ", "v")).Throws<ArgumentException>();
      await Assert.That(() => op.MarkFailed((Exception)null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task GetOperationTreeAsyncHandlesEmptyReaderAndValidatesArguments()
   {
      var sink = new InMemoryAuditSink();
      var opId = AuditOperationId.NewId();

      var tree = await sink.GetOperationTreeAsync(opId);

      await Assert.That(tree.OperationId).IsEqualTo(opId);
      await Assert.That(tree.Summary).IsNull();
      await Assert.That(tree.Children.Count).IsEqualTo(0);

      await Assert.That(async () => await sink.GetOperationTreeAsync(AuditOperationId.Empty)).Throws<ArgumentException>();
      await Assert.That(async () => await ((InMemoryAuditSink)null!).GetOperationTreeAsync(opId)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task GetOperationTreeAsyncMatchesCorrelationIdOnlyAndNonSummaryCompletedChildren()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var opId = AuditOperationId.NewId(clock.GetUtcNow());
      var correlationText = opId.Value.ToString("N", CultureInfo.InvariantCulture);

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "worker.subtask.completed",
         EventVersion = 1,
         Category = "worker",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-1",
         CorrelationId = correlationText,
         OperationId = null,
         PayloadJson = "{\"step\":\"done\"}"
      });

      clock.Advance(TimeSpan.FromSeconds(1));

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "worker.job.completed",
         EventVersion = 1,
         Category = "worker",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-1",
         OperationId = opId,
         PayloadJson = $"{{\"operationId\":\"{opId.Value:D}\",\"status\":\"Succeeded\"}}"
      });

      var tree = await sink.GetOperationTreeAsync(opId, new AuditScopeKey("tenant", "t-1"));

      await Assert.That(tree.Summary).IsNotNull();
      await Assert.That(tree.Summary!.EventCode).IsEqualTo("worker.job.completed");
      await Assert.That(tree.Children.Count).IsEqualTo(1);
      await Assert.That(tree.Children[0].EventCode).IsEqualTo("worker.subtask.completed");
   }
}
