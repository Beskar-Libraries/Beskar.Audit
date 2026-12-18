using System.Buffers;
using System.Text.Json;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Telemetry;
using Beskar.Memory.Buffers;

namespace Beskar.Audit.Streaming;

/// <summary>
/// Real-time anomaly detection sink evaluating incoming records against <see cref="IAuditAnomalyRule"/> rules,
/// retaining recent alerts in an O(1) <see cref="CircularBuffer{T}"/>, dispatching <see cref="IAuditAlertHandler"/>s,
/// and optionally emitting <c>security.anomaly.detected</c> audit entries.
/// </summary>
public sealed class AuditAnomalyEngine : IAuditSink, IDisposable
{
   /// <summary>Canonical event code written when persisting triggered anomalies as audit records.</summary>
   public const string AnomalyEventCode = "security.anomaly.detected";

   private readonly IAuditAnomalyRule[] _rules;
   private readonly IAuditAlertHandler[] _handlers;
   private readonly IAuditSink? _anomalyOutputSink;
   private readonly TimeProvider _timeProvider;
   private readonly AuditMetrics _metrics;
   private readonly Action<Exception>? _onHandlerError;
   private readonly Lock _alertLock = new();
   private readonly CircularBuffer<AuditAlert>? _recentAlerts;

   private long _totalTriggered;
   private int _disposed;

   /// <summary>Total number of anomaly alerts triggered.</summary>
   public long TotalAlertsTriggered => Volatile.Read(ref _totalTriggered);

   /// <summary>Returns a chronological snapshot of the most recently triggered alerts.</summary>
   public IReadOnlyList<AuditAlert> RecentAlerts
   {
      get
      {
         if (_recentAlerts is null || Volatile.Read(ref _disposed) != 0)
         {
            return [];
         }

         using (_alertLock.EnterScope())
         {
            if (Volatile.Read(ref _disposed) != 0 || _recentAlerts.Count == 0)
            {
               return [];
            }

            var snapshot = new AuditAlert[_recentAlerts.Count];
            var written = _recentAlerts.WrittenTwoSpan;
            written.First.CopyTo(snapshot);
            written.Second.CopyTo(snapshot.AsSpan(written.First.Length));

            return snapshot;
         }
      }
   }

   /// <summary>Creates a real-time anomaly detection engine evaluating <paramref name="rules"/>.</summary>
   public AuditAnomalyEngine(
      IEnumerable<IAuditAnomalyRule> rules,
      IEnumerable<IAuditAlertHandler>? alertHandlers = null,
      IAuditSink? anomalyOutputSink = null,
      TimeProvider? timeProvider = null,
      AuditMetrics? metrics = null,
      Action<Exception>? onHandlerError = null,
      int maxRecentAlerts = 200)
   {
      ArgumentNullException.ThrowIfNull(rules);

      _rules = MaterializeArray(rules);
      _handlers = alertHandlers is null ? [] : MaterializeArray(alertHandlers);
      _anomalyOutputSink = anomalyOutputSink;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _metrics = metrics ?? AuditMetrics.Shared;
      _onHandlerError = onHandlerError;
      _recentAlerts = maxRecentAlerts > 0 ? new CircularBuffer<AuditAlert>(maxRecentAlerts) : null;
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (Volatile.Read(ref _disposed) != 0
         || _rules.Length == 0
         || string.Equals(record.EventCode, AnomalyEventCode, StringComparison.Ordinal))
      {
         return;
      }

      var nowUtc = _timeProvider.GetUtcNow();

      for (var i = 0; i < _rules.Length; i++)
      {
         var alert = _rules[i].Evaluate(record, nowUtc);

         if (alert is null)
         {
            continue;
         }

         Interlocked.Increment(ref _totalTriggered);
         _metrics.RecordAlert(alert.RuleId, alert.Severity);

         if (_recentAlerts is not null)
         {
            using (_alertLock.EnterScope())
            {
               if (Volatile.Read(ref _disposed) == 0)
               {
                  _recentAlerts.Add(alert);
               }
            }
         }

         for (var h = 0; h < _handlers.Length; h++)
         {
            try
            {
               await _handlers[h].HandleAsync(alert, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               _onHandlerError?.Invoke(ex);
            }
         }

         if (_anomalyOutputSink is not null)
         {
            var anomalyRecord = BuildAnomalyRecord(alert);

            try
            {
               await _anomalyOutputSink.WriteAsync(anomalyRecord, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
               _onHandlerError?.Invoke(ex);
            }
         }
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      if (_recentAlerts is not null)
      {
         using (_alertLock.EnterScope())
         {
            _recentAlerts.Dispose();
         }
      }
   }

   private static AuditRecord BuildAnomalyRecord(AuditAlert alert)
   {
      var buffer = new ArrayBufferWriter<byte>(256);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("alertId"u8, alert.Id.Value);
         writer.WriteString("ruleId"u8, alert.RuleId);
         writer.WriteString("ruleName"u8, alert.RuleName);
         writer.WriteString("groupKey"u8, alert.GroupKey);
         writer.WriteNumber("matchCount"u8, alert.MatchCount);
         writer.WriteNumber("windowSeconds"u8, alert.Window.TotalSeconds);
         writer.WriteString("triggeringEventCode"u8, alert.TriggeringRecord.EventCode);
         writer.WriteString("triggeringRecordId"u8, alert.TriggeringRecord.Id.Value);
         writer.WriteEndObject();
         writer.Flush();
      }

      return new AuditRecord
      {
         Id = AuditRecordId.NewId(alert.TriggeredAtUtc),
         OccurredAtUtc = alert.TriggeredAtUtc,
         EventCode = AnomalyEventCode,
         EventVersion = 1,
         Category = "security",
         Severity = alert.Severity,
         ScopeType = "security_anomaly",
         ScopeId = alert.Scope.ToString(),
         ActorId = alert.ActorId,
         TargetId = alert.TriggeringRecord.TargetId,
         Message = alert.Summary,
         PayloadUtf8 = buffer.WrittenSpan.ToArray(),
         TraceId = alert.TriggeringRecord.TraceId,
         CorrelationId = alert.TriggeringRecord.CorrelationId,
         OperationId = alert.TriggeringRecord.OperationId,
         ClientIp = alert.TriggeringRecord.ClientIp
      };
   }

   private static T[] MaterializeArray<T>(IEnumerable<T> source)
      where T : class
   {
      if (source is T[] array)
      {
         return array.Length == 0 ? [] : [.. array];
      }

      List<T> list = [.. source];
      return list.Count == 0 ? [] : [.. list];
   }
}
