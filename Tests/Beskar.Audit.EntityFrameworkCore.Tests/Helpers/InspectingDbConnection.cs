using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class InspectingDbConnection(DbConnection inner) : DbConnection
{
   private readonly List<CapturedSqlCommand> _commands = [];

   public DbConnection Inner => inner;

   public IReadOnlyList<CapturedSqlCommand> Commands => _commands;

   [AllowNull]
   public override string ConnectionString
   {
      get => inner.ConnectionString;
      set => inner.ConnectionString = value;
   }

   public override string Database => inner.Database;

   public override string DataSource => inner.DataSource;

   public override string ServerVersion => inner.ServerVersion;

   public override ConnectionState State => inner.State;

   public void ClearCommands()
      => _commands.Clear();

   public override void ChangeDatabase(string databaseName)
      => inner.ChangeDatabase(databaseName);

   public override void Close()
      => inner.Close();

   public override Task CloseAsync()
      => inner.CloseAsync();

   public override void Open()
      => inner.Open();

   public override Task OpenAsync(CancellationToken cancellationToken)
      => inner.OpenAsync(cancellationToken);

   protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
      => new InspectingDbTransaction(inner.BeginTransaction(isolationLevel), this);

   protected override async ValueTask<DbTransaction> BeginDbTransactionAsync(
      IsolationLevel isolationLevel,
      CancellationToken cancellationToken)
      => new InspectingDbTransaction(await inner.BeginTransactionAsync(isolationLevel, cancellationToken), this);

   protected override DbCommand CreateDbCommand()
      => new InspectingDbCommand(inner.CreateCommand(), this, _commands.Add);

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
}
