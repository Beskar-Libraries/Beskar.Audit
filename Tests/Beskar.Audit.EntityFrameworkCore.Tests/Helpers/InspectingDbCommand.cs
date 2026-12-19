using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class InspectingDbCommand(
   DbCommand inner,
   DbConnection owner,
   Action<CapturedSqlCommand> onExecute) : DbCommand
{
   private DbTransaction? _currentTransaction;

   [AllowNull]
   public override string CommandText
   {
      get => inner.CommandText;
      set => inner.CommandText = value;
   }

   public override int CommandTimeout
   {
      get => inner.CommandTimeout;
      set => inner.CommandTimeout = value;
   }

   public override CommandType CommandType
   {
      get => inner.CommandType;
      set => inner.CommandType = value;
   }

   public override bool DesignTimeVisible
   {
      get => inner.DesignTimeVisible;
      set => inner.DesignTimeVisible = value;
   }

   public override UpdateRowSource UpdatedRowSource
   {
      get => inner.UpdatedRowSource;
      set => inner.UpdatedRowSource = value;
   }

   protected override DbConnection? DbConnection
   {
      get => owner;
      set => inner.Connection = value is InspectingDbConnection inspecting ? inspecting.Inner : value;
   }

   protected override DbParameterCollection DbParameterCollection => inner.Parameters;

   protected override DbTransaction? DbTransaction
   {
      get => _currentTransaction;
      set
      {
         _currentTransaction = value;
         inner.Transaction = value is InspectingDbTransaction inspecting ? inspecting.Inner : value;
      }
   }

   public override void Cancel()
      => inner.Cancel();

   public override int ExecuteNonQuery()
   {
      RecordExecution();
      return inner.ExecuteNonQuery();
   }

   public override Task<int> ExecuteNonQueryAsync(CancellationToken cancellationToken)
   {
      RecordExecution();
      return inner.ExecuteNonQueryAsync(cancellationToken);
   }

   public override object? ExecuteScalar()
   {
      RecordExecution();
      return inner.ExecuteScalar();
   }

   public override Task<object?> ExecuteScalarAsync(CancellationToken cancellationToken)
   {
      RecordExecution();
      return inner.ExecuteScalarAsync(cancellationToken);
   }

   public override void Prepare()
      => inner.Prepare();

   protected override DbParameter CreateDbParameter()
      => inner.CreateParameter();

   protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
   {
      RecordExecution();
      return inner.ExecuteReader(behavior);
   }

   protected override Task<DbDataReader> ExecuteDbDataReaderAsync(
      CommandBehavior behavior,
      CancellationToken cancellationToken)
   {
      RecordExecution();
      return inner.ExecuteReaderAsync(behavior, cancellationToken);
   }

   protected override void Dispose(bool disposing)
   {
      if (disposing)
      {
         inner.Dispose();
      }

      base.Dispose(disposing);
   }

   public override ValueTask DisposeAsync()
      => inner.DisposeAsync();

   private void RecordExecution()
   {
      var names = new string[inner.Parameters.Count];

      for (var i = 0; i < names.Length; i++)
      {
         names[i] = inner.Parameters[i].ParameterName;
      }

      onExecute(new CapturedSqlCommand(
         inner.CommandText,
         inner.CommandTimeout,
         inner.Parameters.Count,
         names));
   }
}
