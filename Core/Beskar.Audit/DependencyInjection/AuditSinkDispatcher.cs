using System.Runtime.ExceptionServices;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.DependencyInjection;

internal sealed class AuditSinkDispatcher(IAuditSink[] sinks) : IAuditSink, IAuditFlushableSink
{
   private readonly IAuditSink[] _sinks = sinks;

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      var (_, error) = await WriteWithCommitTrackingAsync(record, ct).ConfigureAwait(false);

      if (error is not null)
      {
         ExceptionDispatchInfo.Throw(error);
      }
   }

   internal async ValueTask<(bool AnyCommitted, Exception? Error)> WriteWithCommitTrackingAsync(
      AuditRecord record,
      CancellationToken ct = default)
   {
      List<Exception>? errors = null;
      var anyCommitted = false;

      for (var i = 0; i < _sinks.Length; i++)
      {
         try
         {
            await _sinks[i].WriteAsync(record, ct).ConfigureAwait(false);
            anyCommitted = true;
         }
         catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
         {
            errors ??= [];
            errors.Add(ex);
         }
         catch (OperationCanceledException ex)
         {
            return (anyCommitted, ex);
         }
      }

      if (errors is null || errors.Count == 0)
      {
         return (anyCommitted, null);
      }

      var combined = errors.Count == 1
         ? errors[0]
         : new AggregateException("One or more audit sinks failed.", errors);

      return (anyCommitted, combined);
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      List<Exception>? errors = null;

      for (var i = 0; i < _sinks.Length; i++)
      {
         try
         {
            await _sinks[i].WriteBatchAsync(records, ct).ConfigureAwait(false);
         }
         catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
         {
            errors ??= [];
            errors.Add(ex);
         }
      }

      ThrowIfErrors(errors);
   }

   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      List<Exception>? errors = null;

      for (var i = 0; i < _sinks.Length; i++)
      {
         if (_sinks[i] is IAuditFlushableSink flushable)
         {
            try
            {
               await flushable.FlushAsync(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               errors ??= [];
               errors.Add(ex);
            }
         }
      }

      ThrowIfErrors(errors);
   }

   private static void ThrowIfErrors(List<Exception>? errors)
   {
      if (errors is null || errors.Count == 0)
      {
         return;
      }

      if (errors.Count == 1)
      {
         ExceptionDispatchInfo.Throw(errors[0]);
      }

      throw new AggregateException(errors);
   }
}
