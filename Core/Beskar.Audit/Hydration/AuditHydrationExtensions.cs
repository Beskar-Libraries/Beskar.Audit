using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Memory.Writers;

namespace Beskar.Audit.Hydration;

/// <summary>
/// Extension members for consuming <see cref="AuditHydratedPage"/> lookups and composing hydrated readers.
/// </summary>
public static class AuditHydrationExtensions
{
   private const int StackCharThreshold = 256;

   extension(AuditHydratedPage page)
   {
      /// <summary>Attempts to look up the hydrated actor entity card for <paramref name="record"/>.</summary>
      public bool TryGetActor(AuditRecord record, out AuditResolvedEntity? entity, string entityType = "user")
      {
         ArgumentNullException.ThrowIfNull(record);

         return page.TryResolve(entityType, record.ActorId, out entity);
      }

      /// <summary>Attempts to look up the hydrated target entity card for <paramref name="record"/>.</summary>
      public bool TryGetTarget(AuditRecord record, out AuditResolvedEntity? entity, string entityType = "user")
      {
         ArgumentNullException.ThrowIfNull(record);

         return page.TryResolve(entityType, record.TargetId, out entity);
      }

      /// <summary>Attempts to look up a strongly-typed raw domain DTO attached to a hydrated entity card.</summary>
      public bool TryGetRaw<T>(string entityType, string? id, out T? value)
      {
         if (page.TryResolve(entityType, id, out var entity) && entity is not null)
         {
            return entity.TryGetRaw(out value);
         }

         value = default;
         return false;
      }

      /// <summary>Returns the hydrated display name for <paramref name="id"/>, or <paramref name="fallback"/> if unresolved.</summary>
      public string? GetDisplayName(string entityType, string? id, string? fallback = null)
         => page.TryResolve(entityType, id, out var entity) && !string.IsNullOrEmpty(entity?.DisplayName)
            ? entity.DisplayName
            : fallback ?? id;

      /// <summary>
      /// Formats a record's message and replaces raw <c>ActorId</c> / <c>TargetId</c> tokens with hydrated display names
      /// using safe identifier-boundary matching.
      /// </summary>
      public string? FormatMessageWithDisplayNames(
         AuditRecord record,
         Func<AuditRecord, string?>? baseMessageFormatter = null,
         string actorEntityType = "user",
         string targetEntityType = "user")
      {
         ArgumentNullException.ThrowIfNull(record);

         var message = baseMessageFormatter is not null
            ? baseMessageFormatter(record) ?? record.Message
            : record.Message;

         if (string.IsNullOrEmpty(message))
         {
            return message;
         }

         var replacements = new List<(string Id, string DisplayName)>(2);
         var actorAdded = false;

         if (!string.IsNullOrEmpty(record.ActorId)
            && page.TryResolve(actorEntityType, record.ActorId, out var actor)
            && !string.IsNullOrEmpty(actor?.DisplayName))
         {
            replacements.Add((record.ActorId, actor.DisplayName));
            actorAdded = true;
         }

         if (!string.IsNullOrEmpty(record.TargetId)
            && (!actorAdded || !string.Equals(record.TargetId, record.ActorId, StringComparison.Ordinal))
            && page.TryResolve(targetEntityType, record.TargetId, out var target)
            && !string.IsNullOrEmpty(target?.DisplayName))
         {
            replacements.Add((record.TargetId, target.DisplayName));
         }

         if (replacements.Count == 0)
         {
            return message;
         }

         replacements.Sort(static (left, right) => right.Id.Length.CompareTo(left.Id.Length));
         return ReplaceTokenBoundaries(message, replacements);
      }
   }

   extension(IAuditReader reader)
   {
      /// <summary>Wraps this reader with batch entity hydration via <paramref name="hydrator"/>.</summary>
      public AuditHydratedReader WithHydration(AuditBatchHydrator hydrator)
         => new(reader, hydrator);

      /// <summary>Queries a page and hydrates all matching entity references using <paramref name="hydrator"/>.</summary>
      public async ValueTask<AuditHydratedPage> QueryHydratedPageAsync(
         AuditQuery query,
         AuditBatchHydrator hydrator,
         IReadOnlyCollection<string>? includeEntityTypes = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(reader);
         ArgumentNullException.ThrowIfNull(query);
         ArgumentNullException.ThrowIfNull(hydrator);

         var page = await reader.QueryPageAsync(query, ct).ConfigureAwait(false);
         return await hydrator.HydrateAsync(page, includeEntityTypes, ct).ConfigureAwait(false);
      }
   }

   private static string ReplaceTokenBoundaries(string input, List<(string Id, string DisplayName)> replacements)
   {
      var inputSpan = input.AsSpan();
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         var position = 0;
         var replaced = false;

         while (position < inputSpan.Length)
         {
            var bestIndex = -1;
            var bestReplacementIndex = -1;

            for (var i = 0; i < replacements.Count; i++)
            {
               var matchIndex = FindNextTokenBoundary(inputSpan, position, replacements[i].Id.AsSpan());

               if (matchIndex < 0)
               {
                  continue;
               }

               if (bestIndex < 0
                  || matchIndex < bestIndex
                  || (matchIndex == bestIndex && replacements[i].Id.Length > replacements[bestReplacementIndex].Id.Length))
               {
                  bestIndex = matchIndex;
                  bestReplacementIndex = i;
               }
            }

            if (bestIndex < 0)
            {
               break;
            }

            var match = replacements[bestReplacementIndex];
            writer.Write(inputSpan[position..bestIndex]);
            writer.Write(match.DisplayName.AsSpan());

            position = bestIndex + match.Id.Length;
            replaced = true;
         }

         if (!replaced)
         {
            return input;
         }

         writer.Write(inputSpan[position..]);
         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static int FindNextTokenBoundary(
      ReadOnlySpan<char> inputSpan,
      int startPosition,
      ReadOnlySpan<char> tokenSpan)
   {
      var searchStart = startPosition;

      while (searchStart <= inputSpan.Length - tokenSpan.Length)
      {
         var relative = inputSpan[searchStart..].IndexOf(tokenSpan, StringComparison.Ordinal);

         if (relative < 0)
         {
            return -1;
         }

         var index = searchStart + relative;
         var leftOk = index == 0 || !IsIdentifierChar(inputSpan[index - 1]);
         var end = index + tokenSpan.Length;
         var rightOk = end >= inputSpan.Length || !IsIdentifierChar(inputSpan[end]);

         if (leftOk && rightOk)
         {
            return index;
         }

         searchStart = index + 1;
      }

      return -1;
   }

   private static bool IsIdentifierChar(char ch)
      => char.IsLetterOrDigit(ch) || ch == '_';
}
