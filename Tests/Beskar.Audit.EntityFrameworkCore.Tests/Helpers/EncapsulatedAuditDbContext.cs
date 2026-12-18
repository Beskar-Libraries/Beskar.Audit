using Beskar.Audit.EntityFrameworkCore.Configuration;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class EncapsulatedAuditDbContext(
   DbContextOptions<EncapsulatedAuditDbContext> options) : DbContext(options)
{
   public DbSet<EncapsulatedTrackedEntity> Items => Set<EncapsulatedTrackedEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit();

      modelBuilder.Entity<EncapsulatedTrackedEntity>(entity =>
      {
         entity.HasKey(e => e.Id);
         entity.Property(e => e.Id).ValueGeneratedOnAdd();
         entity.Property(e => e.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(e => e.Slug).HasMaxLength(64).IsRequired();
         entity.HasIndex(e => e.Slug).IsUnique();
         entity.Property(e => e.OwnerEmail).HasMaxLength(128).IsRequired();
         entity.Property<string>("SecretToken").HasMaxLength(128).IsRequired();
         entity.Property<string>("InternalNote").HasMaxLength(128).IsRequired();
      });
   }
}
