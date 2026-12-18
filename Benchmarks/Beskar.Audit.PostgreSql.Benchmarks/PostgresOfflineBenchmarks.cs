using BenchmarkDotNet.Attributes;
using Beskar.Audit.PostgreSql.Enums;
using Beskar.Audit.PostgreSql.Schema;

namespace Beskar.Audit.PostgreSql.Benchmarks;

[MemoryDiagnoser]
public class PostgresOfflineBenchmarks
{
   private PostgresAuditSchemaOptions _fullOptions = null!;
   private PostgresAuditSchemaOptions _snakeCasePartitionedOptions = null!;

   [GlobalSetup]
   public void Setup()
   {
      _fullOptions = new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "AuditLogs",
         CheckpointsTableName = "AuditCheckpoints",
         IndexProfile = PostgresAuditIndexProfile.Full,
         UseSnakeCaseColumnNames = false
      };

      _snakeCasePartitionedOptions = new PostgresAuditSchemaOptions
      {
         Schema = "audit",
         EntriesTableName = "audit_logs",
         CheckpointsTableName = "audit_checkpoints",
         IndexProfile = PostgresAuditIndexProfile.HighThroughput,
         UseSnakeCaseColumnNames = true
      };
   }

   [Benchmark]
   public string BuildEntriesTableSqlFull()
      => PostgresAuditSchemaSql.BuildEntriesTableSql(_fullOptions);

   [Benchmark]
   public string BuildPartitionedParentTableSqlSnakeCase()
      => PostgresAuditSchemaSql.BuildPartitionedParentTableSql(_snakeCasePartitionedOptions);

   [Benchmark]
   public string BuildCheckpointsTableSql()
      => PostgresAuditSchemaSql.BuildCheckpointsTableSql(_snakeCasePartitionedOptions);

   [Benchmark]
   public string BuildCreateMonthlyPartitionSql()
      => PostgresAuditSchemaSql.BuildCreateMonthlyPartitionSql(2026, 12, "audit_logs", "audit");
}
