using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Concurrency;

public sealed class AmbientContextAndOperationConcurrencyTests
{
   [Test]
   public async Task AuditAmbientContextIsolatesParallelAsyncBranchesWithoutCrossTaskBleed()
   {
      using var parentGuard = AuditAmbientContext.Push(actorId: "parent-actor", traceId: "parent-trace");

      var branchAEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var branchBEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var proceed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      async Task<(string? Actor, string? Trace, string? Ip)> RunBranchAsync(
         string actor,
         string ip,
         TaskCompletionSource entered)
      {
         using var guard = AuditAmbientContext.Push(actorId: actor, clientIp: ip);
         entered.TrySetResult();
         await proceed.Task.ConfigureAwait(false);

         var current = AuditAmbientContext.Current;
         return (current.ActorId, current.TraceId, current.ClientIp);
      }

      var taskA = RunBranchAsync("branch-a", "10.0.0.1", branchAEntered);
      var taskB = RunBranchAsync("branch-b", "10.0.0.2", branchBEntered);

      await Task.WhenAll(branchAEntered.Task, branchBEntered.Task);
      await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("parent-actor");
      await Assert.That(AuditAmbientContext.Current.ClientIp).IsNull();

      proceed.TrySetResult();

      var resA = await taskA;
      var resB = await taskB;

      await Assert.That(resA.Actor).IsEqualTo("branch-a");
      await Assert.That(resA.Trace).IsEqualTo("parent-trace");
      await Assert.That(resA.Ip).IsEqualTo("10.0.0.1");

      await Assert.That(resB.Actor).IsEqualTo("branch-b");
      await Assert.That(resB.Trace).IsEqualTo("parent-trace");
      await Assert.That(resB.Ip).IsEqualTo("10.0.0.2");

      await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("parent-actor");
      await Assert.That(AuditAmbientContext.Current.ClientIp).IsNull();
   }

   [Test]
   public async Task AuditAmbientContextOutOfOrderDisposalUnwindsDisposedScopesCleanly()
   {
      var outer = AuditAmbientContext.Push(actorId: "outer", traceId: "t-outer");
      var middle = AuditAmbientContext.Push(actorId: "middle");
      var inner = AuditAmbientContext.Push(actorId: "inner");

      await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("inner");

      middle.Dispose();
      await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("inner");

      inner.Dispose();
      await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("outer");
      await Assert.That(AuditAmbientContext.Current.TraceId).IsEqualTo("t-outer");

      outer.Dispose();
      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();
      await Assert.That(AuditAmbientContext.Current.ActorId).IsNull();
   }

   [Test]
   public async Task AuditAmbientContextDisposedInAsyncHelperClearsCallerScope()
   {
      var guard = AuditAmbientContext.Push(actorId: "u-temp", traceId: "t-temp");

      await Assert.That(AuditAmbientContext.HasActiveScope).IsTrue();

      await DisposeScopeAsync(guard);

      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();
      await Assert.That(AuditAmbientContext.Current.ActorId).IsNull();
      await Assert.That(AuditAmbientContext.Current.TraceId).IsNull();

      using (AuditAmbientContext.Push(traceId: "t-next"))
      {
         await Assert.That(AuditAmbientContext.Current.ActorId).IsNull();
         await Assert.That(AuditAmbientContext.Current.TraceId).IsEqualTo("t-next");
      }

      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();

      static async Task DisposeScopeAsync(IDisposable scope)
      {
         await Task.Yield();
         scope.Dispose();
      }
   }

   [Test]
   public async Task AuditOperationScopeCountsParallelChildRecordingsAccurately()
   {
      const int childCount = 24;
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new SteppingTimeProvider() });
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      await using var op = recorder.BeginOperation("batch.import", "tenant", "t-1", "actor-1");

      var tasks = Enumerable.Range(0, childCount).Select(i => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);
         await recorder.RecordRawAsync("batch.item", "tenant", "t-1", message: $"item-{i}").ConfigureAwait(false);
      })).ToArray();

      startGate.TrySetResult();
      await Task.WhenAll(tasks);

      var summary = await op.CompleteAsync();

      await Assert.That(summary.ChildEventCount).IsEqualTo(childCount);
      await Assert.That(op.ChildEventCount).IsEqualTo(childCount);
      await Assert.That(sink.Count).IsEqualTo(childCount + 1);
   }

   [Test]
   public async Task AuditOperationScopeConcurrentCompleteAsyncAndDisposeAsyncEmitSingleSummary()
   {
      var summaryWriteEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseSummaryWrite = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var summaryWrites = 0;

      var sink = new GatedAsyncAuditSink(async (record, _, _) =>
      {
         if (record.EventCode.EndsWith(".completed", StringComparison.Ordinal))
         {
            Interlocked.Increment(ref summaryWrites);
            summaryWriteEntered.TrySetResult();
            await releaseSummaryWrite.Task.ConfigureAwait(false);
         }
      });

      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new SteppingTimeProvider() });
      var op = recorder.BeginOperation("race.op", "tenant", "t-1", "actor-1");

      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var completeTasks = Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);
         return await op.CompleteAsync().ConfigureAwait(false);
      })).ToArray();

      var disposeTasks = Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);
         await op.DisposeAsync().ConfigureAwait(false);
      })).ToArray();

      startGate.TrySetResult();
      await summaryWriteEntered.Task;
      releaseSummaryWrite.TrySetResult();

      var summaries = await Task.WhenAll(completeTasks);
      await Task.WhenAll(disposeTasks);

      await Assert.That(summaryWrites).IsEqualTo(1);
      await Assert.That(sink.Received.Count).IsEqualTo(1);

      var expectedId = summaries[0].OperationId;

      for (var i = 1; i < summaries.Length; i++)
      {
         await Assert.That(summaries[i].OperationId).IsEqualTo(expectedId);
      }
   }

   [Test]
   public async Task AuditOperationScopeCompletedInAsyncHelperClearsCallerActiveOperation()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = new SteppingTimeProvider() });
      var op = recorder.BeginOperation("job.run", "tenant", "t-1");

      await Assert.That(AuditOperationScope.Current).IsNotNull();
      await Assert.That(AuditOperationScope.Current!.OperationId).IsEqualTo(op.OperationId);

      await CompleteOperationAsync(op);

      await Assert.That(AuditOperationScope.Current).IsNull();

      var subsequent = await recorder.RecordRawAsync("job.followup", "tenant", "t-1");

      await Assert.That(subsequent.OperationId).IsNull();

      static async Task CompleteOperationAsync(IAuditOperationScope operation)
      {
         await Task.Yield();
         await operation.CompleteAsync().ConfigureAwait(false);
      }
   }
}
