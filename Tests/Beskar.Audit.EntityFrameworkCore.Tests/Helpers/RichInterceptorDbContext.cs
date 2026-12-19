using Beskar.Audit.EntityFrameworkCore.Configuration;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class RichInterceptorDbContext(
   DbContextOptions<RichInterceptorDbContext> options) : DbContext(options)
{
   public DbSet<ClientAssignedTrackedEntity> Clients => Set<ClientAssignedTrackedEntity>();

   public DbSet<EncapsulatedTrackedEntity> AutoItems => Set<EncapsulatedTrackedEntity>();

   public DbSet<CompositeKeyTrackedEntity> CompositeItems => Set<CompositeKeyTrackedEntity>();

   public DbSet<PartialGeneratedCompositeKeyEntity> PartialCompositeItems => Set<PartialGeneratedCompositeKeyEntity>();

   public DbSet<TrackedOrderWithOwnedEntity> Orders => Set<TrackedOrderWithOwnedEntity>();

   public DbSet<BaseTrackedAuditEntity> HierarchyItems => Set<BaseTrackedAuditEntity>();

   public DbSet<UntrackedNoteEntity> Notes => Set<UntrackedNoteEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit();

      modelBuilder.Entity<ClientAssignedTrackedEntity>(entity =>
      {
         entity.HasKey(e => e.Id);
         entity.Property(e => e.Id).ValueGeneratedNever().HasMaxLength(64);
         entity.Property(e => e.ScopeName).HasMaxLength(64).IsRequired();
         entity.Property(e => e.Slug).HasMaxLength(64).IsRequired();
         entity.HasIndex(e => e.Slug).IsUnique();
         entity.Property(e => e.Title).HasMaxLength(128).IsRequired();
         entity.Property<string?>("ShadowNote").HasMaxLength(128);
      });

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

      modelBuilder.Entity<CompositeKeyTrackedEntity>(entity =>
      {
         entity.HasKey(e => new { e.TenantId, e.LocalKey });
         entity.Property(e => e.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(e => e.LocalKey).HasMaxLength(64).IsRequired();
         entity.Property(e => e.Label).HasMaxLength(128).IsRequired();
      });

      modelBuilder.Entity<PartialGeneratedCompositeKeyEntity>(entity =>
      {
         entity.HasKey(e => new { e.TenantId, e.GeneratedPart });
         entity.Property(e => e.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(e => e.GeneratedPart).ValueGeneratedOnAdd().HasDefaultValueSql("77");
         entity.Property(e => e.Description).HasMaxLength(128).IsRequired();
      });

      modelBuilder.Entity<TrackedOrderWithOwnedEntity>(entity =>
      {
         entity.HasKey(e => e.Id);
         entity.Property(e => e.Id).ValueGeneratedNever().HasMaxLength(64);
         entity.Property(e => e.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(e => e.ContactCode)
            .HasConversion(
               static code => code.Value,
               static raw => new TrackedEmailCode(raw))
            .HasMaxLength(128);
         entity.OwnsOne(e => e.ShippingAddress, address =>
         {
            address.Property(a => a.Street).HasMaxLength(128);
            address.Property(a => a.City).HasMaxLength(64);
         });
      });

      modelBuilder.Entity<BaseTrackedAuditEntity>(entity =>
      {
         entity.HasKey(e => e.Id);
         entity.Property(e => e.Id).ValueGeneratedNever().HasMaxLength(64);
         entity.Property(e => e.TenantId).HasMaxLength(64).IsRequired();
         entity.Property(e => e.Name).HasMaxLength(128).IsRequired();
      });

      modelBuilder.Entity<DerivedTrackedAuditEntity>(entity =>
      {
         entity.Property(e => e.Code).HasMaxLength(64).IsRequired();
      });

      modelBuilder.Entity<UntrackedNoteEntity>(entity =>
      {
         entity.HasKey(e => e.Id);
         entity.Property(e => e.Id).ValueGeneratedOnAdd();
         entity.Property(e => e.Body).HasMaxLength(128).IsRequired();
      });
   }
}
