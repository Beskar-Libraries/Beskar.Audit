using System.Collections.Concurrent;
using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Streaming;

/// <summary>
/// Thread-safe sliding-window threshold rule detecting burst anomalies with per-key cooldown suppression.
/// </summary>
public sealed class AuditThresholdRule : IAuditAnomalyRule
{
   private const int MaxTrackedBuckets = 10_000;

   private readonly ConcurrentDictionary<string, AuditRuleWindowBucket> _buckets = new(StringComparer.Ordinal);

   /// <inheritdoc />
   public string RuleId { get; }

   /// <inheritdoc />
   public string Name { get; }

   /// <summary>Predicate selecting which incoming audit records count toward this rule.</summary>
   public Func<AuditRecord, bool> Predicate { get; }

   /// <summary>Minimum matching event count within <see cref="Window"/> required to trigger an alert.</summary>
   public int Threshold { get; }

   /// <summary>Sliding observation window duration.</summary>
   public TimeSpan Window { get; }

   /// <summary>Grouping dimension used to partition sliding-window counters.</summary>
   public AuditRuleGroupBy GroupBy { get; }

   /// <summary>Minimum cooldown interval before the same group key can alert again.</summary>
   public TimeSpan Cooldown { get; }

   /// <summary>Severity assigned to emitted <see cref="AuditAlert"/> instances.</summary>
   public AuditSeverity AlertSeverity { get; }

   /// <summary>Creates a sliding-window threshold anomaly detection rule.</summary>
   public AuditThresholdRule(
      string ruleId,
      string name,
      Func<AuditRecord, bool> predicate,
      int threshold,
      TimeSpan window,
      AuditRuleGroupBy groupBy = AuditRuleGroupBy.ActorInScope,
      TimeSpan? cooldown = null,
      AuditSeverity alertSeverity = AuditSeverity.Security)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(ruleId);
      ArgumentException.ThrowIfNullOrWhiteSpace(name);
      ArgumentNullException.ThrowIfNull(predicate);
      ArgumentOutOfRangeException.ThrowIfLessThan(threshold, 1);

      if (window <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(window), "Window must be positive.");
      }

      RuleId = ruleId;
      Name = name;
      Predicate = predicate;
      Threshold = threshold;
      Window = window;
      GroupBy = groupBy;
      Cooldown = cooldown ?? TimeSpan.FromMinutes(1);
      AlertSeverity = alertSeverity;
   }

   /// <summary>
   /// Creates an anti-nuke / rogue-moderator rule triggering when one actor performs
   /// <paramref name="threshold"/> or more destructive events in the same scope within <paramref name="window"/>.
   /// </summary>
   public static AuditThresholdRule AntiNuke(
      string ruleId,
      string name,
      IReadOnlyCollection<string> destructiveEventCodes,
      int threshold = 5,
      TimeSpan? window = null,
      TimeSpan? cooldown = null)
   {
      ArgumentNullException.ThrowIfNull(destructiveEventCodes);

      var codeSet = new HashSet<string>(destructiveEventCodes, StringComparer.Ordinal);

      return new AuditThresholdRule(
         ruleId,
         name,
         record => codeSet.Contains(record.EventCode),
         threshold,
         window ?? TimeSpan.FromSeconds(60),
         AuditRuleGroupBy.ActorInScope,
         cooldown ?? TimeSpan.FromMinutes(2),
         AuditSeverity.Security);
   }

   /// <summary>
   /// Creates a credential-stuffing / brute-force rule grouped by client IP address.
   /// </summary>
   public static AuditThresholdRule CredentialStuffing(
      string ruleId,
      string name,
      string failedLoginEventCode,
      int threshold = 10,
      TimeSpan? window = null,
      TimeSpan? cooldown = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(failedLoginEventCode);

      return new AuditThresholdRule(
         ruleId,
         name,
         record => string.Equals(record.EventCode, failedLoginEventCode, StringComparison.Ordinal),
         threshold,
         window ?? TimeSpan.FromSeconds(60),
         AuditRuleGroupBy.ClientIp,
         cooldown ?? TimeSpan.FromMinutes(5),
         AuditSeverity.Security);
   }

   /// <inheritdoc />
   public AuditAlert? Evaluate(AuditRecord record, DateTimeOffset nowUtc)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (!Predicate(record))
      {
         return null;
      }

      var groupKey = BuildGroupKey(record, GroupBy);

      if (groupKey is null)
      {
         return null;
      }

      while (true)
      {
         if (!_buckets.TryGetValue(groupKey, out var bucket))
         {
            if (_buckets.Count >= MaxTrackedBuckets)
            {
               PruneBuckets(nowUtc);
            }

            bucket = _buckets.GetOrAdd(groupKey, static _ => new AuditRuleWindowBucket());
         }

         using (bucket.Gate.EnterScope())
         {
            if (bucket.IsEvicted)
            {
               _buckets.TryRemove(new KeyValuePair<string, AuditRuleWindowBucket>(groupKey, bucket));
               continue;
            }

            if (nowUtc < bucket.CooldownUntilUtc)
            {
               return null;
            }

            var cutoff = SubtractClamped(nowUtc, Window);

            while (bucket.Timestamps.Count > 0 && bucket.Timestamps.Peek() < cutoff)
            {
               bucket.Timestamps.Dequeue();
            }

            bucket.Timestamps.Enqueue(nowUtc);

            if (bucket.Timestamps.Count < Threshold)
            {
               return null;
            }

            var matchCount = bucket.Timestamps.Count;
            bucket.CooldownUntilUtc = AddClamped(nowUtc, Cooldown);
            bucket.Timestamps.Clear();

            var summary = string.Create(
               CultureInfo.InvariantCulture,
               $"Rule '{Name}' triggered: {matchCount} matching event(s) within {Window.TotalSeconds:0.#}s for key '{groupKey}' (last: {record.EventCode}).");

            var alertTimestamp = nowUtc < DateTimeOffset.UnixEpoch ? DateTimeOffset.UnixEpoch : nowUtc;

            return new AuditAlert(
               AuditAlertId.NewId(alertTimestamp),
               RuleId,
               Name,
               AlertSeverity,
               nowUtc,
               record.ScopeKey,
               record.ActorId,
               groupKey,
               matchCount,
               Window,
               record,
               summary);
         }
      }
   }

   private void PruneBuckets(DateTimeOffset nowUtc)
   {
      var cutoff = SubtractClamped(nowUtc, Window);

      foreach (var entry in _buckets)
      {
         var bucket = entry.Value;
         var evicted = false;

         using (bucket.Gate.EnterScope())
         {
            if (bucket.IsEvicted)
            {
               evicted = true;
            }
            else if (nowUtc >= bucket.CooldownUntilUtc)
            {
               while (bucket.Timestamps.Count > 0 && bucket.Timestamps.Peek() < cutoff)
               {
                  bucket.Timestamps.Dequeue();
               }

               if (bucket.Timestamps.Count == 0)
               {
                  bucket.IsEvicted = true;
                  evicted = true;
               }
            }
         }

         if (evicted)
         {
            _buckets.TryRemove(entry);
         }
      }

      if (_buckets.Count >= MaxTrackedBuckets)
      {
         var targetRemovals = _buckets.Count - (MaxTrackedBuckets * 3 / 4);

         foreach (var entry in _buckets)
         {
            if (targetRemovals <= 0)
            {
               break;
            }

            using (entry.Value.Gate.EnterScope())
            {
               entry.Value.IsEvicted = true;
            }

            if (_buckets.TryRemove(entry))
            {
               targetRemovals--;
            }
         }
      }
   }

   private static DateTimeOffset SubtractClamped(DateTimeOffset timestamp, TimeSpan delta)
      => timestamp.UtcTicks - delta.Ticks <= DateTimeOffset.MinValue.UtcTicks
         ? DateTimeOffset.MinValue
         : timestamp - delta;

   private static DateTimeOffset AddClamped(DateTimeOffset timestamp, TimeSpan delta)
      => timestamp.UtcTicks >= DateTimeOffset.MaxValue.UtcTicks - delta.Ticks
         ? DateTimeOffset.MaxValue
         : timestamp + delta;

   private static string? BuildGroupKey(AuditRecord record, AuditRuleGroupBy groupBy)
      => groupBy switch
      {
         AuditRuleGroupBy.ActorInScope => string.IsNullOrEmpty(record.ActorId)
            ? null
            : $"{record.ScopeKey}|actor:{record.ActorId}",
         AuditRuleGroupBy.ActorGlobal => string.IsNullOrEmpty(record.ActorId)
            ? null
            : $"actor:{record.ActorId}",
         AuditRuleGroupBy.Scope => record.ScopeKey.ToString(),
         AuditRuleGroupBy.ClientIp => string.IsNullOrEmpty(record.ClientIp)
            ? null
            : $"ip:{record.ClientIp}",
         AuditRuleGroupBy.TargetInScope => string.IsNullOrEmpty(record.TargetId)
            ? null
            : $"{record.ScopeKey}|target:{record.TargetId}",
         _ => AuditScopeKey.GlobalCanonicalValue
      };
}
