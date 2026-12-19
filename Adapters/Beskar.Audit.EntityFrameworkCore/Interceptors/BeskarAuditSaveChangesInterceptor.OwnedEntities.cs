using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Beskar.Audit.EntityFrameworkCore.Interceptors;

public sealed partial class BeskarAuditSaveChangesInterceptor
{
   private const int MaxOwnedEntityDepth = 16;

   private void VisitOwnedReferenceChanges(
      Utf8JsonWriter? writer,
      EntityEntry entry,
      EntityState effectiveState,
      EntityEntry? previousEntry,
      Dictionary<string, EfCoreTrackedPropertyPolicy> parentPolicies,
      in EfCoreTrackedPropertyPolicy inheritedPolicy,
      string? jsonPrefix,
      string? clrPrefix,
      List<EntityEntry>? deletedOwnedEntries,
      string? subjectId,
      bool hasTrackedValueDiff,
      bool skipUnchangedOnDelete,
      int depth,
      ref int changedCount)
   {
      if (depth >= MaxOwnedEntityDepth || !HasOwnedReferenceNavigations(entry.Metadata))
      {
         return;
      }

      var isProbe = writer is null;

      foreach (var reference in entry.References)
      {
         if (!IsOwnedReferenceNavigation(reference.Metadata, out var navigation))
         {
            continue;
         }

         var navPolicy = CombineOwnedPropertyPolicy(inheritedPolicy, ResolveMemberPolicy(reference.Metadata, parentPolicies));

         if (ShouldOmitProperty(navPolicy))
         {
            continue;
         }

         var targetEntry = reference.TargetEntry;
         var nextJsonPrefix = isProbe ? null : CombineSegment(jsonPrefix, navPolicy.JsonPropertyName);
         var nextClrPrefix = isProbe ? null : CombineSegment(clrPrefix, navigation.Name);

         if (effectiveState == EntityState.Added)
         {
            if (targetEntry is null || targetEntry.State is EntityState.Deleted or EntityState.Detached)
            {
               continue;
            }

            VisitOwnedSubtree(
               writer,
               targetEntry,
               EntityState.Added,
               previousEntry: null,
               navPolicy,
               nextJsonPrefix,
               nextClrPrefix,
               deletedOwnedEntries: null,
               subjectId,
               hasTrackedValueDiff: false,
               skipUnchangedValues: false,
               depth + 1,
               ref changedCount);

            continue;
         }

         if (effectiveState == EntityState.Deleted)
         {
            var sourceEntry = targetEntry is not null && targetEntry.State is not (EntityState.Added or EntityState.Detached)
               ? targetEntry
               : FindPreviousOwnedEntry(entry, previousEntry, navigation, targetEntry, deletedOwnedEntries);

            if (sourceEntry is null || sourceEntry.State is EntityState.Added or EntityState.Detached)
            {
               continue;
            }

            VisitOwnedSubtree(
               writer,
               sourceEntry,
               EntityState.Deleted,
               previousEntry: null,
               navPolicy,
               nextJsonPrefix,
               nextClrPrefix,
               deletedOwnedEntries,
               subjectId,
               hasTrackedValueDiff: false,
               skipUnchangedValues: skipUnchangedOnDelete,
               depth + 1,
               ref changedCount);

            if (isProbe && changedCount > 0)
            {
               return;
            }

            continue;
         }

         var deletedEntry = FindPreviousOwnedEntry(entry, previousEntry, navigation, targetEntry, deletedOwnedEntries);

         if (targetEntry is { State: EntityState.Added })
         {
            VisitOwnedSubtree(
               writer,
               targetEntry,
               EntityState.Added,
               deletedEntry,
               navPolicy,
               nextJsonPrefix,
               nextClrPrefix,
               deletedOwnedEntries,
               subjectId,
               hasTrackedValueDiff,
               skipUnchangedValues: true,
               depth + 1,
               ref changedCount);
         }
         else if (targetEntry is null || targetEntry.State == EntityState.Deleted)
         {
            var removedEntry = targetEntry is { State: EntityState.Deleted } ? targetEntry : deletedEntry;

            if (removedEntry is not null)
            {
               VisitOwnedSubtree(
                  writer,
                  removedEntry,
                  EntityState.Deleted,
                  previousEntry: null,
                  navPolicy,
                  nextJsonPrefix,
                  nextClrPrefix,
                  deletedOwnedEntries,
                  subjectId,
                  hasTrackedValueDiff: false,
                  skipUnchangedValues: true,
                  depth + 1,
                  ref changedCount);
            }
         }
         else if (targetEntry.State != EntityState.Detached)
         {
            VisitOwnedSubtree(
               writer,
               targetEntry,
               EntityState.Modified,
               previousEntry: null,
               navPolicy,
               nextJsonPrefix,
               nextClrPrefix,
               deletedOwnedEntries,
               subjectId,
               hasTrackedValueDiff,
               skipUnchangedValues: false,
               depth + 1,
               ref changedCount);
         }

         if (isProbe && changedCount > 0)
         {
            return;
         }
      }
   }

   private void VisitOwnedSubtree(
      Utf8JsonWriter? writer,
      EntityEntry ownedEntry,
      EntityState mode,
      EntityEntry? previousEntry,
      in EfCoreTrackedPropertyPolicy navPolicy,
      string? jsonPrefix,
      string? clrPrefix,
      List<EntityEntry>? deletedOwnedEntries,
      string? subjectId,
      bool hasTrackedValueDiff,
      bool skipUnchangedValues,
      int depth,
      ref int changedCount)
   {
      var ownedPolicies = PolicyCache.GetOrAdd(ownedEntry.Metadata.ClrType, BuildPolicies);
      var ownership = ownedEntry.Metadata.FindOwnership();
      var isProbe = writer is null;
      var emitProperties = mode != EntityState.Modified || ownedEntry.State == EntityState.Modified;

      if (emitProperties)
      {
         foreach (var property in ownedEntry.Properties)
         {
            if (ShouldSkipOwnedProperty(property.Metadata, ownership))
            {
               continue;
            }

            if (mode == EntityState.Modified && !property.IsModified)
            {
               continue;
            }

            var policy = CombineOwnedPropertyPolicy(navPolicy, ResolveMemberPolicy(property.Metadata, ownedPolicies));

            if (ShouldOmitProperty(policy))
            {
               continue;
            }

            var clrName = property.Metadata.Name;
            object? before;
            object? after;

            if (mode == EntityState.Added)
            {
               before = GetPreviousPropertyValue(previousEntry, clrName);
               after = property.CurrentValue;

               if (skipUnchangedValues && ArePropertyValuesEqual(before, after))
               {
                  continue;
               }
            }
            else if (mode == EntityState.Deleted)
            {
               before = property.OriginalValue;
               after = null;

               if (skipUnchangedValues && before is null)
               {
                  continue;
               }
            }
            else if (hasTrackedValueDiff)
            {
               if (ArePropertyValuesEqual(property.OriginalValue, property.CurrentValue))
               {
                  continue;
               }

               before = property.OriginalValue;
               after = property.CurrentValue;
            }
            else
            {
               before = null;
               after = property.CurrentValue;
            }

            EmitPropertyChange(
               writer,
               jsonPrefix,
               clrPrefix,
               clrName,
               policy,
               before,
               after,
               subjectId,
               ref changedCount);

            if (isProbe && changedCount > 0)
            {
               return;
            }
         }
      }

      var childState = mode == EntityState.Added && skipUnchangedValues
         ? EntityState.Modified
         : mode;

      VisitOwnedReferenceChanges(
         writer,
         ownedEntry,
         childState,
         previousEntry,
         ownedPolicies,
         navPolicy,
         jsonPrefix,
         clrPrefix,
         deletedOwnedEntries,
         subjectId,
         hasTrackedValueDiff,
         skipUnchangedOnDelete: mode == EntityState.Deleted && skipUnchangedValues,
         depth,
         ref changedCount);
   }

   private static bool HasOwnedReferenceNavigations(IEntityType entityType)
   {
      foreach (var navigation in entityType.GetNavigations())
      {
         if (IsOwnedReferenceNavigation(navigation, out _))
         {
            return true;
         }
      }

      return false;
   }

   private static bool IsOwnedReferenceNavigation(INavigationBase navigation, out INavigation ownedNavigation)
   {
      if (navigation is INavigation candidate
         && !candidate.IsCollection
         && candidate.ForeignKey.IsOwnership
         && !candidate.IsOnDependent)
      {
         ownedNavigation = candidate;
         return true;
      }

      ownedNavigation = null!;
      return false;
   }

   private static bool HasChangedOwnedDescendant(
      EntityEntry entry,
      List<EntityEntry>? deletedOwnedEntries,
      int depth)
   {
      if (depth >= MaxOwnedEntityDepth || !HasOwnedReferenceNavigations(entry.Metadata))
      {
         return false;
      }

      foreach (var reference in entry.References)
      {
         if (!IsOwnedReferenceNavigation(reference.Metadata, out var navigation))
         {
            continue;
         }

         var targetEntry = reference.TargetEntry;

         if (targetEntry is not null)
         {
            if (targetEntry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted
               || HasChangedOwnedDescendant(targetEntry, deletedOwnedEntries, depth + 1))
            {
               return true;
            }
         }

         if (FindDeletedOwnedEntry(entry, navigation, targetEntry, deletedOwnedEntries) is not null)
         {
            return true;
         }
      }

      return false;
   }

   private static EntityEntry? FindPreviousOwnedEntry(
      EntityEntry parentEntry,
      EntityEntry? previousParentEntry,
      INavigation navigation,
      EntityEntry? currentTargetEntry,
      List<EntityEntry>? deletedOwnedEntries)
   {
      if (previousParentEntry is null)
      {
         return FindDeletedOwnedEntry(parentEntry, navigation, currentTargetEntry, deletedOwnedEntries);
      }

      if (previousParentEntry.Metadata.FindNavigation(navigation.Name) is not { } previousNavigation)
      {
         return null;
      }

      var previousTarget = previousParentEntry.Reference(previousNavigation).TargetEntry;

      if (previousTarget is not null
         && !ReferenceEquals(previousTarget, currentTargetEntry)
         && previousTarget.State != EntityState.Added)
      {
         return previousTarget;
      }

      return FindDeletedOwnedEntry(previousParentEntry, previousNavigation, currentTargetEntry, deletedOwnedEntries);
   }

   private static EntityEntry? FindDeletedOwnedEntry(
      EntityEntry parentEntry,
      INavigation navigation,
      EntityEntry? excludeEntry,
      List<EntityEntry>? deletedOwnedEntries)
   {
      if (deletedOwnedEntries is null)
      {
         return null;
      }

      var expectedOwnership = navigation.ForeignKey;

      for (var i = 0; i < deletedOwnedEntries.Count; i++)
      {
         var candidate = deletedOwnedEntries[i];

         if (!ReferenceEquals(candidate, excludeEntry)
            && ReferenceEquals(candidate.Metadata.FindOwnership(), expectedOwnership)
            && MatchesOwnerKey(parentEntry, candidate, expectedOwnership))
         {
            return candidate;
         }
      }

      return null;
   }

   private static bool MatchesOwnerKey(
      EntityEntry parentEntry,
      EntityEntry ownedEntry,
      IForeignKey ownership)
   {
      var principalProperties = ownership.PrincipalKey.Properties;
      var foreignKeyProperties = ownership.Properties;

      if (principalProperties.Count != foreignKeyProperties.Count)
      {
         return false;
      }

      for (var i = 0; i < principalProperties.Count; i++)
      {
         var principalProperty = parentEntry.Property(principalProperties[i]);
         var principalValue = parentEntry.State == EntityState.Deleted
            ? principalProperty.OriginalValue
            : principalProperty.CurrentValue;

         var foreignKeyProperty = ownedEntry.Property(foreignKeyProperties[i]);
         var foreignKeyValue = ownedEntry.State == EntityState.Deleted
            ? foreignKeyProperty.OriginalValue
            : foreignKeyProperty.CurrentValue;

         if (!ArePropertyValuesEqual(principalValue, foreignKeyValue))
         {
            return false;
         }
      }

      return true;
   }

   private static object? GetPreviousPropertyValue(EntityEntry? previousEntry, string propertyName)
   {
      if (previousEntry is null)
      {
         return null;
      }

      return previousEntry.Metadata.FindProperty(propertyName) is { } previousProperty
         ? previousEntry.Property(previousProperty).OriginalValue
         : null;
   }

   private static bool ShouldSkipOwnedProperty(IProperty property, IForeignKey? ownership)
   {
      if (property.IsPrimaryKey())
      {
         return true;
      }

      if (ownership is not null)
      {
         var foreignKeyProperties = ownership.Properties;

         for (var i = 0; i < foreignKeyProperties.Count; i++)
         {
            if (ReferenceEquals(foreignKeyProperties[i], property))
            {
               return true;
            }
         }
      }

      return false;
   }
}
