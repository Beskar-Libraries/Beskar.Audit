using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Example.Localization.Hydration;

public sealed class AccountDirectoryResolver : IAuditBatchEntityResolver
{
   private static readonly Dictionary<string, string> Users = new(StringComparer.Ordinal)
   {
      ["u-agent"] = "Leia Organa",
      ["u-customer"] = "Luke Skywalker",
      ["u-lead"] = "Mon Mothma"
   };

   public string EntityType => "user";

   public ValueTask<IReadOnlyDictionary<string, AuditResolvedEntity>> ResolveBatchAsync(
      IReadOnlyCollection<string> ids,
      CancellationToken ct = default)
   {
      var resolved = new Dictionary<string, AuditResolvedEntity>(ids.Count, StringComparer.Ordinal);

      foreach (var id in ids)
      {
         if (Users.TryGetValue(id, out var displayName))
         {
            resolved[id] = new AuditResolvedEntity
            {
               EntityType = EntityType,
               Id = id,
               DisplayName = displayName
            };
         }
      }

      return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(resolved);
   }
}
