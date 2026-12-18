using Beskar.Audit.EntityFrameworkCore.Configuration;
using Beskar.Audit.EntityFrameworkCore.Enums;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Benchmarks.Helpers;

public sealed class BenchmarkAuditDbContext(DbContextOptions<BenchmarkAuditDbContext> options) : DbContext(options)
{
   public DbSet<BenchmarkTrackedRole> Roles => Set<BenchmarkTrackedRole>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit(o => o.IndexProfile = AuditIndexProfile.Full);

      modelBuilder.Entity<BenchmarkTrackedRole>(entity =>
      {
         entity.ToTable("BenchmarkRoles");
         entity.HasKey(r => r.Id);
         entity.Property(r => r.GuildId).HasMaxLength(64).IsRequired();
         entity.Property(r => r.Name).HasMaxLength(128).IsRequired();
         entity.Property(r => r.WebhookSecret).HasMaxLength(128).IsRequired();
      });
   }
}
