using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CallbackDbCommandInterceptor : DbCommandInterceptor
{
   public Action<DbCommand>? OnReaderExecuting { get; init; }

   public Func<DbCommand, CancellationToken, ValueTask>? OnReaderExecutingAsync { get; init; }

   public Action<DbCommand>? OnReaderExecuted { get; init; }

   public Func<DbCommand, CancellationToken, ValueTask>? OnReaderExecutedAsync { get; init; }

   public Action<DbCommand>? OnNonQueryExecuting { get; init; }

   public Func<DbCommand, CancellationToken, ValueTask>? OnNonQueryExecutingAsync { get; init; }

   public override InterceptionResult<DbDataReader> ReaderExecuting(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<DbDataReader> result)
   {
      OnReaderExecuting?.Invoke(command);
      return base.ReaderExecuting(command, eventData, result);
   }

   public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<DbDataReader> result,
      CancellationToken cancellationToken = default)
   {
      if (OnReaderExecutingAsync is not null)
      {
         await OnReaderExecutingAsync(command, cancellationToken);
      }

      return await base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
   }

   public override DbDataReader ReaderExecuted(
      DbCommand command,
      CommandExecutedEventData eventData,
      DbDataReader result)
   {
      OnReaderExecuted?.Invoke(command);
      return base.ReaderExecuted(command, eventData, result);
   }

   public override async ValueTask<DbDataReader> ReaderExecutedAsync(
      DbCommand command,
      CommandExecutedEventData eventData,
      DbDataReader result,
      CancellationToken cancellationToken = default)
   {
      if (OnReaderExecutedAsync is not null)
      {
         await OnReaderExecutedAsync(command, cancellationToken);
      }

      return await base.ReaderExecutedAsync(command, eventData, result, cancellationToken);
   }

   public override InterceptionResult<int> NonQueryExecuting(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<int> result)
   {
      OnNonQueryExecuting?.Invoke(command);
      return base.NonQueryExecuting(command, eventData, result);
   }

   public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<int> result,
      CancellationToken cancellationToken = default)
   {
      if (OnNonQueryExecutingAsync is not null)
      {
         await OnNonQueryExecutingAsync(command, cancellationToken);
      }

      return await base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
   }
}
