using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Benchmarks.Helpers;

internal sealed class SqliteDbContextFactory(DbContextOptions<BenchmarkAuditDbContext> options)
   : IDbContextFactory<BenchmarkAuditDbContext>
{
   public BenchmarkAuditDbContext CreateDbContext()
      => new(options);
}
