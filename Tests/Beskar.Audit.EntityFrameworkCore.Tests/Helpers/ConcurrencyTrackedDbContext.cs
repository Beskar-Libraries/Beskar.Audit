using Beskar.Audit.EntityFrameworkCore.Configuration;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class ConcurrencyTrackedDbContext(DbContextOptions<ConcurrencyTrackedDbContext> options) : DbContext(options)
{
   public DbSet<ConcurrencyTrackedEntity> Items => Set<ConcurrencyTrackedEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit();
      modelBuilder.Entity<ConcurrencyTrackedEntity>(entity =>
      {
         entity.HasKey(static e => e.Id);
         entity.Property(static e => e.RowVersion).IsConcurrencyToken();
      });
   }
}
