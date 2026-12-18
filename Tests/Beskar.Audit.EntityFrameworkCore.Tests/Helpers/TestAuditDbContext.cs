using Beskar.Audit.EntityFrameworkCore.Configuration;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TestAuditDbContext(
   DbContextOptions<TestAuditDbContext> options,
   Action<BeskarAuditModelOptions>? configureAudit = null,
   string modelCacheKey = "default") : DbContext(options)
{
   public string ModelCacheKey { get; } = modelCacheKey;

   public DbSet<TrackedGuildEntity> Guilds => Set<TrackedGuildEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit(configureAudit);

      modelBuilder.Entity<TrackedGuildEntity>(entity =>
      {
         entity.HasKey(g => g.Id);
         entity.Property(g => g.GuildId).HasMaxLength(64).IsRequired();
         entity.Property(g => g.Title).HasMaxLength(128).IsRequired();
      });
   }
}
