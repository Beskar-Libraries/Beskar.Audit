using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class SharedSqliteDatabase : IAsyncDisposable
{
   private readonly SqliteConnection _keeper;

   public string ConnectionString { get; }

   private SharedSqliteDatabase(string connectionString, SqliteConnection keeper)
   {
      ConnectionString = connectionString;
      _keeper = keeper;
   }

   public static async ValueTask<SharedSqliteDatabase> CreateAsync()
   {
      var name = "beskar_" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      var connectionString = string.Create(CultureInfo.InvariantCulture, $"DataSource=file:{name}?mode=memory&cache=shared");
      var keeper = new SqliteConnection(connectionString);

      await keeper.OpenAsync();

      return new SharedSqliteDatabase(connectionString, keeper);
   }

   public ValueTask DisposeAsync()
      => _keeper.DisposeAsync();
}
