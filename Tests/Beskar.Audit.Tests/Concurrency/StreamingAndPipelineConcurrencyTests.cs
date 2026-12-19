using System.Collections.Concurrent;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Hydration;
using Beskar.Audit.Streaming;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.Upcasting;

namespace Beskar.Audit.Tests.Concurrency;

public sealed class StreamingAndPipelineConcurrencyTests
{
   private static AuditRecord CreateRecord(int index, string? actorId = "actor-1")
   {
      var ts = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero).AddMilliseconds(index);

      return new AuditRecord
      {
         Id = AuditRecordId.NewId(ts),
         OccurredAtUtc = ts,
         EventCode = $"evt.{index}",
         EventVersion = 1,
         Category = "stream",
         Severity = AuditSeverity.Warning,
         ScopeType = "tenant",
         ScopeId = "t-1",
         ActorId = actorId
      };
   }

   [Test]
   public async Task AuditLiveStreamSlowConsumerDropsOldestWithoutBlockingPublisherOrFastConsumer()
   {
      using var stream = new AuditLiveStream(defaultSubscriberCapacity: 16);

      var slowFirstRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var releaseSlow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var fastDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var slowReceived = new List<string>();
      var fastReceived = new List<string>();

      var slowEnumerable = stream.SubscribeAsync(scopeFilter: null, minSeverity: null, bufferCapacity: 2);
      var fastEnumerable = stream.SubscribeAsync(scopeFilter: null, minSeverity: null, bufferCapacity: 32);

      await Assert.That(stream.SubscriberCount).IsEqualTo(2);

      var slowTask = Task.Run(async () =>
      {
         await foreach (var item in slowEnumerable)
         {
            slowReceived.Add(item.EventCode);

            if (slowReceived.Count == 1)
            {
               slowFirstRead.TrySetResult();
               await releaseSlow.Task.ConfigureAwait(false);
            }
         }
      });

      var fastTask = Task.Run(async () =>
      {
         await foreach (var item in fastEnumerable)
         {
            fastReceived.Add(item.EventCode);

            if (fastReceived.Count == 10)
            {
               fastDone.TrySetResult();
            }
         }
      });

      stream.Publish(CreateRecord(0));
      await slowFirstRead.Task;

      for (var i = 1; i < 10; i++)
      {
         stream.Publish(CreateRecord(i));
      }

      await fastDone.Task;
      await Assert.That(fastReceived.Count).IsEqualTo(10);

      releaseSlow.TrySetResult();
      stream.Dispose();

      await Task.WhenAll(slowTask, fastTask);

      await Assert.That(slowReceived[0]).IsEqualTo("evt.0");
      await Assert.That(slowReceived.Count).IsEqualTo(3);
      await Assert.That(slowReceived[^2]).IsEqualTo("evt.8");
      await Assert.That(slowReceived[^1]).IsEqualTo("evt.9");
   }

   [Test]
   public async Task AuditLiveStreamCancellationWakesBlockedSubscriberAndRemovesSubscription()
   {
      using var stream = new AuditLiveStream();
      using var cts = new CancellationTokenSource();

      var enumerable = stream.SubscribeAsync(ct: cts.Token);
      await Assert.That(stream.SubscriberCount).IsEqualTo(1);

      var enumerator = enumerable.GetAsyncEnumerator(cts.Token);
      var moveTask = enumerator.MoveNextAsync().AsTask();

      cts.Cancel();

      await Assert.That(async () => await moveTask).Throws<OperationCanceledException>();
      await enumerator.DisposeAsync();
      await Assert.That(stream.SubscriberCount).IsEqualTo(0);
   }

   [Test]
   public async Task AuditLiveStreamDisposeWakesActiveSubscribersCleanly()
   {
      var stream = new AuditLiveStream();
      var sub1 = stream.SubscribeAsync();
      var sub2 = stream.SubscribeAsync();

      await Assert.That(stream.SubscriberCount).IsEqualTo(2);

      var enum1 = sub1.GetAsyncEnumerator();
      var enum2 = sub2.GetAsyncEnumerator();

      var move1 = enum1.MoveNextAsync().AsTask();
      var move2 = enum2.MoveNextAsync().AsTask();

      stream.Dispose();

      var has1 = await move1;
      var has2 = await move2;

      await enum1.DisposeAsync();
      await enum2.DisposeAsync();

      await Assert.That(has1).IsFalse();
      await Assert.That(has2).IsFalse();
      await Assert.That(stream.SubscriberCount).IsEqualTo(0);
   }

   [Test]
   public async Task AuditAnomalyEngineConcurrentBurstProducesExactSingleAlertAndSafeRecentSnapshots()
   {
      var clock = new DeterministicTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
      var rule = new AuditThresholdRule(
         "r-burst",
         "Burst Rule",
         static r => r.EventCode.StartsWith("evt.", StringComparison.Ordinal),
         threshold: 5,
         window: TimeSpan.FromMinutes(1),
         groupBy: AuditRuleGroupBy.ActorInScope,
         cooldown: TimeSpan.FromMinutes(5));

      var handler = new RecordingAlertHandler();
      using var engine = new AuditAnomalyEngine([rule], [handler], timeProvider: clock, maxRecentAlerts: 4);

      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var writeTasks = Enumerable.Range(0, 20).Select(i => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);
         await engine.WriteAsync(CreateRecord(i, actorId: "same-actor")).ConfigureAwait(false);
      })).ToArray();

      var snapshotTasks = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);

         for (var k = 0; k < 20; k++)
         {
            var snap = engine.RecentAlerts;

            if (snap.Count > 4)
            {
               throw new InvalidOperationException("Ring buffer exceeded max capacity.");
            }
         }
      })).ToArray();

      startGate.TrySetResult();
      await Task.WhenAll(writeTasks);
      await Task.WhenAll(snapshotTasks);

      await Assert.That(engine.TotalAlertsTriggered).IsEqualTo(1);
      await Assert.That(handler.Alerts.Count).IsEqualTo(1);
      await Assert.That(engine.RecentAlerts.Count).IsEqualTo(1);
   }

   [Test]
   public async Task CachingAuditBatchEntityResolverHandlesConcurrentResolveInvalidateAndClear()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new DelegateAuditBatchEntityResolver(
         "user",
         (ids, _) =>
         {
            var dict = new Dictionary<string, AuditResolvedEntity>(StringComparer.Ordinal);

            foreach (var id in ids)
            {
               dict[id] = new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = $"Name-{id}" };
            }

            return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(dict);
         });

      var cache = new CachingAuditBatchEntityResolver(inner, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(1), maxEntries: 64, timeProvider: clock);
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var failures = new ConcurrentBag<Exception>();

      var tasks = Enumerable.Range(0, 16).Select(worker => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);

         try
         {
            for (var i = 0; i < 20; i++)
            {
               var id = $"u-{(worker + i) % 10}";
               var resolved = await cache.ResolveBatchAsync([id]).ConfigureAwait(false);

               if (!resolved.TryGetValue(id, out var entity) || entity.DisplayName != $"Name-{id}")
               {
                  throw new InvalidOperationException("Unexpected resolved entity.");
               }

               if (i % 5 == 0)
               {
                  cache.Invalidate(id);
               }

               if (worker == 0 && i == 10)
               {
                  cache.Clear();
               }
            }
         }
         catch (Exception ex)
         {
            failures.Add(ex);
         }
      })).ToArray();

      startGate.TrySetResult();
      await Task.WhenAll(tasks);

      await Assert.That(failures.IsEmpty).IsTrue();
   }

   [Test]
   public async Task AuditUpcasterPipelineHandlesConcurrentRegisterAndUpcast()
   {
      var pipeline = new AuditUpcasterPipeline();
      pipeline.Register("ev.concurrent", 1, 2, static span => Encoding.UTF8.GetBytes("{\"v\":2}"));
      pipeline.Register("ev.concurrent", 2, 3, static span => Encoding.UTF8.GetBytes("{\"v\":3}"));

      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var tasks = new List<Task>(16);

      for (var i = 0; i < 8; i++)
      {
         var idx = i;
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);

            for (var k = 0; k < 25; k++)
            {
               pipeline.Register($"ev.extra.{idx}", 1, 2, static _ => Encoding.UTF8.GetBytes("{\"v\":2}"));
            }
         }));
      }

      for (var i = 0; i < 8; i++)
      {
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);

            for (var k = 0; k < 25; k++)
            {
               var upgraded = pipeline.Upcast("ev.concurrent", 1, 3, "{\"v\":1}"u8.ToArray());

               if (Encoding.UTF8.GetString(upgraded.Span) != "{\"v\":3}")
               {
                  throw new InvalidOperationException("Unexpected upcast payload.");
               }
            }
         }));
      }

      startGate.TrySetResult();
      await Task.WhenAll(tasks);

      await Assert.That(pipeline.Count).IsEqualTo(10);
   }
}
