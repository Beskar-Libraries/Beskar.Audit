namespace Beskar.Audit.Sinks.Files;

/// <summary>
/// Configuration options for <see cref="FileAuditSink"/> rolling NDJSON persistence.
/// </summary>
public sealed class FileAuditSinkOptions
{
   /// <summary>Target directory where NDJSON audit segment files are stored.</summary>
   public required string DirectoryPath { get; set; }

   /// <summary>Filename prefix for generated segment files (default: <c>audit</c>).</summary>
   public string FilePrefix { get; set; } = "audit";

   /// <summary>Maximum bytes per segment file before rolling to a new segment (<c>0</c> = unlimited; default: 32 MiB).</summary>
   public long MaxFileSizeBytes { get; set; } = 32 * 1024 * 1024;

   /// <summary>When <c>true</c>, flushes the active file stream after every write or batch for durability.</summary>
   public bool FlushImmediately { get; set; } = true;
}
