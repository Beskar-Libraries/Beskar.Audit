using System.Data;
using System.Data.Common;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class InspectingDbTransaction(DbTransaction inner, DbConnection owner) : DbTransaction
{
   public DbTransaction Inner => inner;

   public override IsolationLevel IsolationLevel => inner.IsolationLevel;

   protected override DbConnection DbConnection => owner;

   public override void Commit()
      => inner.Commit();

   public override Task CommitAsync(CancellationToken cancellationToken = default)
      => inner.CommitAsync(cancellationToken);

   public override void Rollback()
      => inner.Rollback();

   public override Task RollbackAsync(CancellationToken cancellationToken = default)
      => inner.RollbackAsync(cancellationToken);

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
