using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Example.Core.Hydration;

public sealed class UserDirectoryResolver : IAuditBatchEntityResolver
{
   private static readonly Dictionary<string, (string Name, string Handle)> Directory = new(StringComparer.Ordinal)
   {
      ["u-mod"] = ("Ahsoka Tano", "@ahsoka"),
      ["u-raider"] = ("Cad Bane", "@cadbane"),
      ["u-owner"] = ("Din Djarin", "@mando")
   };

   public string EntityType => "user";

   public int BatchQueryCount { get; private set; }

   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      BatchQueryCount++;

      var resolved = new Dictionary<string, AuditResolvedEntity>(ids.Count, StringComparer.Ordinal);

      foreach (var id in ids)
      {
         if (Directory.TryGetValue(id, out var profile))
         {
            resolved[id] = new AuditResolvedEntity
            {
               EntityType = EntityType,
               Id = id,
               DisplayName = profile.Name,
               SecondaryText = profile.Handle
            };
         }
      }

      return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(resolved);
   }
}
