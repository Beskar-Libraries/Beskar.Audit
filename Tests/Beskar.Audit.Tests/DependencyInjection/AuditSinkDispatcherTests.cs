using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.DependencyInjection;

public sealed class AuditSinkDispatcherTests
{
   private static AuditRecord CreateRecord(string code = "disp.ev")
   {
      var ts = new DateTimeOffset(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

      return new AuditRecord
      {
         Id = AuditRecordId.NewId(ts),
         OccurredAtUtc = ts,
         EventCode = code,
         EventVersion = 1,
         Category = "disp",
         Severity = AuditSeverity.Info
      };
   }

   [Test]
   public async Task WriteAsyncContinuesToSecondSinkWhenFirstFailsAndRethrowsDirectly()
   {
      var failing = new CustomCallbackSink(onWrite: static (_, _) => throw new IOException("sink1 failed"));
      var healthy = new InMemoryAuditSink();
      var dispatcher = new AuditSinkDispatcher([failing, healthy]);

      await Assert.That(async () => await dispatcher.WriteAsync(CreateRecord())).Throws<IOException>();
      await Assert.That(healthy.Count).IsEqualTo(1);
   }

   [Test]
   public async Task WriteAsyncAggregatesMultipleFailuresIntoAggregateException()
   {
      var fail1 = new CustomCallbackSink(onWrite: static (_, _) => throw new IOException("err1"));
      var healthy = new InMemoryAuditSink();
      var fail2 = new CustomCallbackSink(onWrite: static (_, _) => throw new InvalidOperationException("err2"));
      var dispatcher = new AuditSinkDispatcher([fail1, healthy, fail2]);

      AggregateException? caught = null;

      try
      {
         await dispatcher.WriteAsync(CreateRecord());
      }
      catch (AggregateException ex)
      {
         caught = ex;
      }

      await Assert.That(caught).IsNotNull();
      await Assert.That(caught!.InnerExceptions.Count).IsEqualTo(2);
      await Assert.That(caught.InnerExceptions[0]).IsTypeOf<IOException>();
      await Assert.That(caught.InnerExceptions[1]).IsTypeOf<InvalidOperationException>();
      await Assert.That(healthy.Count).IsEqualTo(1);
   }

   [Test]
   public async Task WriteBatchAsyncContinuesOnPartialFailureAndAggregatesMultipleErrors()
   {
      var fail1 = new CustomCallbackSink(onWriteBatch: static (_, _) => throw new IOException("b1"));
      var healthy = new InMemoryAuditSink();
      var fail2 = new CustomCallbackSink(onWriteBatch: static (_, _) => throw new InvalidOperationException("b2"));
      var dispatcher = new AuditSinkDispatcher([fail1, healthy, fail2]);

      AggregateException? caught = null;

      try
      {
         await dispatcher.WriteBatchAsync([CreateRecord("a"), CreateRecord("b")]);
      }
      catch (AggregateException ex)
      {
         caught = ex;
      }

      await Assert.That(caught).IsNotNull();
      await Assert.That(caught!.InnerExceptions.Count).IsEqualTo(2);
      await Assert.That(healthy.Count).IsEqualTo(2);
   }

   [Test]
   public async Task WriteBatchAsyncRethrowsSingleExceptionDirectly()
   {
      var fail1 = new CustomCallbackSink(onWriteBatch: static (_, _) => throw new TimeoutException("batch timeout"));
      var healthy = new InMemoryAuditSink();
      var dispatcher = new AuditSinkDispatcher([fail1, healthy]);

      await Assert.That(async () => await dispatcher.WriteBatchAsync([CreateRecord()])).Throws<TimeoutException>();
      await Assert.That(healthy.Count).IsEqualTo(1);
   }

   [Test]
   public async Task FlushAsyncSkipsNonFlushableSinksAndFlushesAllFlushableSinks()
   {
      var nonFlushable = new InMemoryAuditSink();
      var flushable1 = new CustomFlushableSink();
      var flushable2 = new CustomFlushableSink();
      var dispatcher = new AuditSinkDispatcher([nonFlushable, flushable1, flushable2]);

      await dispatcher.FlushAsync();

      await Assert.That(flushable1.FlushCalls).IsEqualTo(1);
      await Assert.That(flushable2.FlushCalls).IsEqualTo(1);
   }

   [Test]
   public async Task FlushAsyncContinuesAfterFirstFailureAndAggregatesMultipleFailures()
   {
      var failFlush1 = new CustomFlushableSink(onFlush: static _ => throw new IOException("flush1"));
      var okFlush = new CustomFlushableSink();
      var failFlush2 = new CustomFlushableSink(onFlush: static _ => throw new InvalidOperationException("flush2"));
      var dispatcher = new AuditSinkDispatcher([failFlush1, okFlush, failFlush2]);

      AggregateException? caught = null;

      try
      {
         await dispatcher.FlushAsync();
      }
      catch (AggregateException ex)
      {
         caught = ex;
      }

      await Assert.That(caught).IsNotNull();
      await Assert.That(caught!.InnerExceptions.Count).IsEqualTo(2);
      await Assert.That(okFlush.FlushCalls).IsEqualTo(1);
   }

   [Test]
   public async Task WriteAsyncAbortsImmediatelyWhenCancelledTokenCausesOperationCanceledException()
   {
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var cancelling = new CustomCallbackSink(onWrite: static (_, ct) =>
      {
         ct.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });
      var second = new InMemoryAuditSink();
      var dispatcher = new AuditSinkDispatcher([cancelling, second]);

      await Assert.That(async () => await dispatcher.WriteAsync(CreateRecord(), cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(second.Count).IsEqualTo(0);
   }

   [Test]
   public async Task WriteAsyncContinuesToSecondSinkWhenOperationCanceledExceptionIsNotCallerCancellation()
   {
      var internalTimeout = new CustomCallbackSink(onWrite: static (_, _) => throw new TaskCanceledException("internal http timeout"));
      var second = new InMemoryAuditSink();
      var dispatcher = new AuditSinkDispatcher([internalTimeout, second]);

      await Assert.That(async () => await dispatcher.WriteAsync(CreateRecord(), CancellationToken.None))
         .Throws<TaskCanceledException>();

      await Assert.That(second.Count).IsEqualTo(1);
   }

   [Test]
   public async Task WriteBatchAsyncAbortsOnCallerCancellationButContinuesOnNonCallerCancellation()
   {
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var cancelling = new CustomCallbackSink(onWriteBatch: static (_, ct) =>
      {
         ct.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });
      var second1 = new InMemoryAuditSink();
      var dispatcher1 = new AuditSinkDispatcher([cancelling, second1]);

      await Assert.That(async () => await dispatcher1.WriteBatchAsync([CreateRecord()], cts.Token))
         .Throws<OperationCanceledException>();
      await Assert.That(second1.Count).IsEqualTo(0);

      var internalCancel = new CustomCallbackSink(onWriteBatch: static (_, _) => throw new OperationCanceledException("internal"));
      var second2 = new InMemoryAuditSink();
      var dispatcher2 = new AuditSinkDispatcher([internalCancel, second2]);

      await Assert.That(async () => await dispatcher2.WriteBatchAsync([CreateRecord()], CancellationToken.None))
         .Throws<OperationCanceledException>();
      await Assert.That(second2.Count).IsEqualTo(1);
   }

   [Test]
   public async Task FlushAsyncAbortsOnCallerCancellationButContinuesOnNonCallerCancellation()
   {
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var cancellingFlush = new CustomFlushableSink(onFlush: static ct =>
      {
         ct.ThrowIfCancellationRequested();
         return ValueTask.CompletedTask;
      });
      var okFlush1 = new CustomFlushableSink();
      var dispatcher1 = new AuditSinkDispatcher([cancellingFlush, okFlush1]);

      await Assert.That(async () => await dispatcher1.FlushAsync(cts.Token))
         .Throws<OperationCanceledException>();
      await Assert.That(okFlush1.FlushCalls).IsEqualTo(0);

      var internalCancelFlush = new CustomFlushableSink(onFlush: static _ => throw new OperationCanceledException("internal"));
      var okFlush2 = new CustomFlushableSink();
      var dispatcher2 = new AuditSinkDispatcher([internalCancelFlush, okFlush2]);

      await Assert.That(async () => await dispatcher2.FlushAsync(CancellationToken.None))
         .Throws<OperationCanceledException>();
      await Assert.That(okFlush2.FlushCalls).IsEqualTo(1);
   }
}
