using Beskar.Audit.EntityFrameworkCore.Configuration;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class CustomColumnAuditDbContext(
   DbContextOptions<CustomColumnAuditDbContext> options) : DbContext(options)
{
   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      modelBuilder.ConfigureBeskarAudit(o =>
      {
         o.EntriesTableName = "tbl_audit_entries";
         o.OutboxTableName = "tbl_audit_outbox";
         o.ScopeHeadsTableName = "tbl_audit_heads";
         o.CheckpointsTableName = "tbl_audit_checkpoints";
         o.SubjectKeysTableName = "tbl_audit_keys";
      });

      modelBuilder.Entity<AuditEntryEntity>(entity =>
      {
         entity.Property(e => e.Id).HasColumnName("entry_id");
         entity.Property(e => e.EventCode).HasColumnName("evt_code");
         entity.Property(e => e.PayloadJson).HasColumnName("payload_body");
         entity.Property(e => e.UserAgent).HasColumnName("ua_header");
      });

      modelBuilder.Entity<AuditOutboxEntity>(entity =>
      {
         entity.Property(e => e.Id).HasColumnName("outbox_id");
         entity.Property(e => e.PayloadLineJson).HasColumnName("line_json");
         entity.Property(e => e.DeadLettered).HasColumnName("is_dead");
      });
   }
}
