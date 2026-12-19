using Beskar.Audit.EntityFrameworkCore.Configuration;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TrackedDisposeAuditDbContext(
   DbContextOptions<TrackedDisposeAuditDbContext> options) : DbContext(options)
{
   public bool IsDisposed { get; private set; }

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit();
   }

   public override void Dispose()
   {
      IsDisposed = true;
      base.Dispose();
   }

   public override ValueTask DisposeAsync()
   {
      IsDisposed = true;
      return base.DisposeAsync();
   }
}
