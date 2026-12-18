using System.Diagnostics.CodeAnalysis;

namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// NativeAOT-safe resolved entity metadata card returned during read-time batch hydration.
/// </summary>
public sealed class AuditResolvedEntity
{
   /// <summary>Logical entity type identifier (for example, <c>user</c> or <c>role</c>).</summary>
   public required string EntityType { get; init; }

   /// <summary>Entity identifier matching the referenced ID in the audit record.</summary>
   public required string Id { get; init; }

   /// <summary>Primary display label (for example, username or role name).</summary>
   public string? DisplayName { get; init; }

   /// <summary>Optional avatar or icon URL.</summary>
   public string? AvatarUrl { get; init; }

   /// <summary>Optional secondary descriptive label.</summary>
   public string? SecondaryText { get; init; }

   /// <summary>Indicates whether the referenced entity has been deleted or deactivated.</summary>
   public bool IsDeleted { get; init; }

   /// <summary>Optional flat string metadata map for presentation or HTTP serialization.</summary>
   public IReadOnlyDictionary<string, string?>? Metadata { get; init; }

   /// <summary>Optional strongly-typed domain object for zero-serialization in-process consumption.</summary>
   public object? Raw { get; init; }

   /// <summary>Attempts to retrieve <see cref="Raw"/> cast to <typeparamref name="T"/>.</summary>
   public bool TryGetRaw<T>([MaybeNullWhen(false)] out T value)
   {
      if (Raw is T typed)
      {
         value = typed;
         return true;
      }

      value = default;
      return false;
   }
}
