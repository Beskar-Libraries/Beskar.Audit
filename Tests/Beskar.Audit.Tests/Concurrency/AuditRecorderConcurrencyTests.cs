using System.Collections.Concurrent;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Concurrency;

public sealed class AuditRecorderConcurrencyTests
{
   private static async IAsyncEnumerable<AuditRecord> ToAsync(IEnumerable<AuditRecord> records)
   {
      foreach (var record in records)
      {
         yield return record;
      }

      await Task.CompletedTask;
   }

   private static (AuditScopeKey First, AuditScopeKey Second) FindTwoScopesOnDistinctStripes()
   {
      var first = new AuditScopeKey("tenant", "stripe-a");
      var firstStripe = first.ComputeShardHash() & 31u;

      for (var i = 0; i < 1000; i++)
      {
         var candidate = new AuditScopeKey("tenant", $"stripe-b-{i}");

         if ((candidate.ComputeShardHash() & 31u) != firstStripe)
         {
            return (first, candidate);
         }
      }

      throw new InvalidOperationException("Failed to locate distinct stripe scope.");
   }

   [Test]
   public async Task SameScopeConcurrentWritesSerializeThroughContendedGateIntoValidChain()
   {
      const int totalWrites = 16;
      var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var sink = new GatedAsyncAuditSink(async (_, index, _) =>
      {
         if (index == 1)
         {
            firstEntered.TrySetResult();
            await releaseFirst.Task.ConfigureAwait(false);
         }
      });

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var firstTask = recorder.RecordRawAsync("order.step", "tenant", "same-scope").AsTask();
      await firstEntered.Task;

      var remainingTasks = new Task<AuditRecord>[totalWrites - 1];

      for (var i = 0; i < remainingTasks.Length; i++)
      {
         var idx = i + 2;
         remainingTasks[i] = Task.Run(() => recorder.RecordRawAsync("order.step", "tenant", "same-scope", message: $"step-{idx}").AsTask());
      }

      releaseFirst.TrySetResult();

      var allRecords = new List<AuditRecord>(totalWrites)
      {
         await firstTask
      };
      allRecords.AddRange(await Task.WhenAll(remainingTasks));

      var ordered = allRecords.OrderBy(r => r.ScopeSequence.Value).ToList();

      await Assert.That(ordered.Count).IsEqualTo(totalWrites);

      for (var i = 0; i < totalWrites; i++)
      {
         await Assert.That(ordered[i].ScopeSequence.Value).IsEqualTo(i + 1);
      }

      var verification = await AuditChainVerifier.VerifyAsync(ToAsync(ordered));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(totalWrites);
   }

   [Test]
   public async Task DistinctScopesOnDifferentStripesExecuteInParallelWithIndependentValidChains()
   {
      var (scopeA, scopeB) = FindTwoScopesOnDistinctStripes();
      var enteredA = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var enteredB = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseBoth = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var sink = new GatedAsyncAuditSink(async (record, _, _) =>
      {
         if (record.ScopeKey == scopeA)
         {
            enteredA.TrySetResult();
         }
         else if (record.ScopeKey == scopeB)
         {
            enteredB.TrySetResult();
         }

         await releaseBoth.Task.ConfigureAwait(false);
      });

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var taskA = recorder.RecordRawAsync("parallel.a", scopeA.ScopeType, scopeA.ScopeId).AsTask();
      var taskB = recorder.RecordRawAsync("parallel.b", scopeB.ScopeType, scopeB.ScopeId).AsTask();

      await Task.WhenAll(enteredA.Task, enteredB.Task);

      releaseBoth.TrySetResult();

      var recA = await taskA;
      var recB = await taskB;

      await Assert.That(recA.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(recB.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);

      var verifyA = await AuditChainVerifier.VerifyAsync(ToAsync([recA]));
      var verifyB = await AuditChainVerifier.VerifyAsync(ToAsync([recB]));

      await Assert.That(verifyA.IsValid).IsTrue();
      await Assert.That(verifyB.IsValid).IsTrue();
   }

   [Test]
   public async Task CancellingWaiterOnContendedScopeGateDoesNotLeakGateForSubsequentWrites()
   {
      var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var sink = new GatedAsyncAuditSink(async (_, index, ct) =>
      {
         ct.ThrowIfCancellationRequested();

         if (index == 1)
         {
            firstEntered.TrySetResult();
            await releaseFirst.Task.ConfigureAwait(false);
         }
      });

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var firstTask = recorder.RecordRawAsync("gate.first", "tenant", "cancel-scope").AsTask();
      await firstEntered.Task;

      using var waiterCts = new CancellationTokenSource();
      var waiterTask = recorder.RecordRawAsync("gate.cancelled", "tenant", "cancel-scope", ct: waiterCts.Token).AsTask();

      waiterCts.Cancel();

      await Assert.That(async () => await waiterTask).Throws<OperationCanceledException>();

      using var preCancelledCts = new CancellationTokenSource();
      preCancelledCts.Cancel();

      await Assert.That(async () => await recorder.RecordRawAsync("gate.precancel", "tenant", "cancel-scope", ct: preCancelledCts.Token))
         .Throws<OperationCanceledException>();

      releaseFirst.TrySetResult();

      var firstRecord = await firstTask;
      var secondRecord = await recorder.RecordRawAsync("gate.second", "tenant", "cancel-scope");

      await Assert.That(firstRecord.ScopeSequence.Value).IsEqualTo(1);
      await Assert.That(secondRecord.ScopeSequence.Value).IsEqualTo(2);
      await Assert.That(secondRecord.PreviousHash).IsEqualTo(firstRecord.Hash);

      var verification = await AuditChainVerifier.VerifyAsync(ToAsync([firstRecord, secondRecord]));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task AsyncSinkExceptionReleasesGateWithoutAdvancingChainHead()
   {
      var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var failFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var sink = new GatedAsyncAuditSink(async (_, index, _) =>
      {
         if (index == 1)
         {
            firstEntered.TrySetResult();
            await failFirst.Task.ConfigureAwait(false);
            throw new IOException("Simulated async sink write failure.");
         }
      });

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var firstTask = recorder.RecordRawAsync("fail.first", "tenant", "fault-scope").AsTask();
      await firstEntered.Task;

      var secondTask = recorder.RecordRawAsync("ok.second", "tenant", "fault-scope").AsTask();

      failFirst.TrySetResult();

      await Assert.That(async () => await firstTask).Throws<IOException>();

      var secondRecord = await secondTask;

      await Assert.That(secondRecord.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(secondRecord.PreviousHash).IsEqualTo(AuditHash.Genesis);

      var verification = await AuditChainVerifier.VerifyAsync(ToAsync([secondRecord]));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(1);
   }

   [Test]
   public async Task ContendedAsyncSinkExceptionReleasesGateWithoutAdvancingChainHead()
   {
      var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var secondEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var failSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var sink = new GatedAsyncAuditSink(async (record, _, _) =>
      {
         if (record.EventCode == "step.1")
         {
            firstEntered.TrySetResult();
            await releaseFirst.Task.ConfigureAwait(false);
         }
         else if (record.EventCode == "step.2")
         {
            secondEntered.TrySetResult();
            await failSecond.Task.ConfigureAwait(false);
            throw new InvalidOperationException("Contended write failed.");
         }
      });

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var t1 = recorder.RecordRawAsync("step.1", "tenant", "contended-fault").AsTask();
      await firstEntered.Task;

      var t2 = recorder.RecordRawAsync("step.2", "tenant", "contended-fault").AsTask();
      releaseFirst.TrySetResult();

      var r1 = await t1;
      await secondEntered.Task;

      var t3 = recorder.RecordRawAsync("step.3", "tenant", "contended-fault").AsTask();
      failSecond.TrySetResult();

      await Assert.That(async () => await t2).Throws<InvalidOperationException>();

      var r3 = await t3;

      await Assert.That(r1.ScopeSequence.Value).IsEqualTo(1);
      await Assert.That(r3.ScopeSequence.Value).IsEqualTo(2);
      await Assert.That(r3.PreviousHash).IsEqualTo(r1.Hash);

      var verification = await AuditChainVerifier.VerifyAsync(ToAsync([r1, r3]));

      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task HighConcurrencyMultiScopeFanOutProducesValidIndependentChains()
   {
      const int scopeCount = 8;
      const int writesPerScope = 12;

      var store = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         store,
         new AuditRecorderOptions
         {
            TimeProvider = new SteppingTimeProvider(),
            HashChainMode = AuditHashChainMode.InRecorder
         });

      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var tasks = new List<Task<AuditRecord>>(scopeCount * writesPerScope);

      for (var s = 0; s < scopeCount; s++)
      {
         var scopeId = $"fanout-{s}";

         for (var w = 0; w < writesPerScope; w++)
         {
            var writeIndex = w;
            tasks.Add(Task.Run(async () =>
            {
               await startGate.Task.ConfigureAwait(false);
               return await recorder.RecordRawAsync("fanout.item", "tenant", scopeId, message: $"m-{writeIndex}").ConfigureAwait(false);
            }));
         }
      }

      startGate.TrySetResult();
      var results = await Task.WhenAll(tasks);

      await Assert.That(results.Length).IsEqualTo(scopeCount * writesPerScope);

      for (var s = 0; s < scopeCount; s++)
      {
         var scope = new AuditScopeKey("tenant", $"fanout-{s}");
         var scopeRecords = results.Where(r => r.ScopeKey == scope).OrderBy(r => r.ScopeSequence.Value).ToList();

         await Assert.That(scopeRecords.Count).IsEqualTo(writesPerScope);

         var verification = await AuditChainVerifier.VerifyAsync(ToAsync(scopeRecords));

         await Assert.That(verification.IsValid).IsTrue();
         await Assert.That(verification.VerifiedCount).IsEqualTo(writesPerScope);
      }
   }
}
