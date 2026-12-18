using Beskar.Audit.EntityFrameworkCore.Configuration;
using Beskar.Audit.Example.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.Example.EntityFrameworkCore.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
   public DbSet<WorkspaceEntity> Workspaces => Set<WorkspaceEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit();

      modelBuilder.Entity<WorkspaceEntity>(entity =>
      {
         entity.HasKey(w => w.Id);
         entity.Property(w => w.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(w => w.Name).HasMaxLength(128).IsRequired();
      });
   }
}
