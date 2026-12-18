using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class DelegateDbContextFactory<TContext>(Func<TContext> factory) : IDbContextFactory<TContext>
   where TContext : DbContext
{
   public TContext CreateDbContext()
      => factory();
}
