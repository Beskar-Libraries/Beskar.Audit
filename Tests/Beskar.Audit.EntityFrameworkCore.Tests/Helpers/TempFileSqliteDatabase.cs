using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TempFileSqliteDatabase : IAsyncDisposable
{
   public string FilePath { get; }

   public string ConnectionString { get; }

   private TempFileSqliteDatabase(string filePath, string connectionString)
   {
      FilePath = filePath;
      ConnectionString = connectionString;
   }

   public static async ValueTask<TempFileSqliteDatabase> CreateAsync()
   {
      var fileName = string.Create(CultureInfo.InvariantCulture, $"beskar_audit_{Guid.NewGuid():N}.db");
      var filePath = Path.Combine(Path.GetTempPath(), fileName);
      var connectionString = new SqliteConnectionStringBuilder
      {
         DataSource = filePath,
         Mode = SqliteOpenMode.ReadWriteCreate,
         DefaultTimeout = 30
      }.ToString();

      await using (var conn = new SqliteConnection(connectionString))
      {
         await conn.OpenAsync();

         await using var cmd = conn.CreateCommand();
         cmd.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
         await cmd.ExecuteNonQueryAsync();
      }

      return new TempFileSqliteDatabase(filePath, connectionString);
   }

   public ValueTask DisposeAsync()
   {
      using (var conn = new SqliteConnection(ConnectionString))
      {
         SqliteConnection.ClearPool(conn);
      }

      TryDeleteFile(FilePath);
      TryDeleteFile(FilePath + "-wal");
      TryDeleteFile(FilePath + "-shm");

      return ValueTask.CompletedTask;
   }

   private static void TryDeleteFile(string path)
   {
      try
      {
         if (File.Exists(path))
         {
            File.Delete(path);
         }
      }
      catch (IOException)
      {
      }
      catch (UnauthorizedAccessException)
      {
      }
   }
}
