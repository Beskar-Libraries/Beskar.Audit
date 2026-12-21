using System.Diagnostics;
using System.Globalization;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Telemetry;

namespace Beskar.Audit.Recording;

/// <summary>
/// Grouped audit operation scope linking nested audit entries under a shared <see cref="AuditOperationId"/>
/// and emitting a parent completion summary record.
/// </summary>
public sealed class AuditOperationScope : IAuditOperationScope
{
   private static readonly AsyncLocal<AuditOperationScope?> ActiveOperation = new();

   internal static AuditOperationScope? Current => GetActiveOperation();

   private readonly IAuditRecorder _recorder;
   private readonly AuditOperationScope? _parent;
   private readonly IDisposable _ambientGuard;
   private readonly Activity? _activity;
   private readonly TimeProvider _timeProvider;

   private readonly long _startTimestamp;
   private readonly Lock _gate = new();
   private readonly Dictionary<string, string?> _details = new(StringComparer.Ordinal);

   private readonly string? _actorId;
   private readonly string? _targetId;
   private readonly string? _category;
   private readonly AuditSeverity _severity;

   private int _childCount;
   private AuditOperationStatus _status = AuditOperationStatus.InProgress;
   private string? _failureReason;
   private Task<AuditOperationSummary>? _completionTask;

   /// <inheritdoc />
   public AuditOperationId OperationId { get; }

   /// <inheritdoc />
   public AuditOperationId? ParentOperationId => _parent?.OperationId;

   /// <inheritdoc />
   public string OperationName { get; }

   /// <inheritdoc />
   public AuditScopeKey Scope { get; }

   /// <inheritdoc />
   public AuditOperationStatus Status => _status;

   /// <inheritdoc />
   public int ChildEventCount => Volatile.Read(ref _childCount);

   /// <inheritdoc />
   public AuditRecord? SummaryRecord { get; private set; }

   /// <summary>Optional actor identifier inherited by child audit entries recorded within this scope.</summary>
   public string? ActorId => _actorId;

   private bool IsCompleted => Volatile.Read(ref _completionTask) is not null;

   internal AuditOperationScope(
      IAuditRecorder recorder,
      string operationName,
      string? scopeType,
      string? scopeId,
      string? actorId,
      string? targetId,
      string? category,
      AuditSeverity severity,
      bool enableTracing,
      TimeProvider timeProvider)
   {
      ArgumentNullException.ThrowIfNull(recorder);
      ArgumentException.ThrowIfNullOrWhiteSpace(operationName);

      _recorder = recorder;
      _parent = GetActiveOperation();
      _actorId = actorId;
      _targetId = targetId;
      _category = category;
      _severity = severity;
      _timeProvider = timeProvider;
      _startTimestamp = timeProvider.GetTimestamp();

      OperationId = AuditOperationId.NewId(timeProvider.GetUtcNow());
      OperationName = operationName;
      Scope = new AuditScopeKey(scopeType, scopeId);

      _ambientGuard = AuditAmbientContext.Push(
         actorId: actorId,
         correlationId: OperationId.Value.ToString("N", CultureInfo.InvariantCulture),
         operationId: OperationId);

      try
      {
         _activity = enableTracing
            ? AuditActivitySource.StartOperationActivity(operationName, scopeType, scopeId)
            : null;
      }
      catch
      {
         _ambientGuard.Dispose();
         throw;
      }

      ActiveOperation.Value = this;
   }

   internal void IncrementChildCount()
      => Interlocked.Increment(ref _childCount);

   /// <inheritdoc />
   public IAuditOperationScope AddDetail(string key, string? value)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(key);

      using (_gate.EnterScope())
      {
         if (_completionTask is null)
         {
            _details[key] = value;
         }
      }

      return this;
   }

   /// <inheritdoc />
   public void MarkFailed(string? reason = null)
   {
      using (_gate.EnterScope())
      {
         if (_completionTask is null)
         {
            _status = AuditOperationStatus.Failed;
            _failureReason = reason;
         }
      }
   }

   /// <summary>Marks this operation as failed using details from <paramref name="exception"/>.</summary>
   public void MarkFailed(Exception exception)
   {
      ArgumentNullException.ThrowIfNull(exception);

      using (_gate.EnterScope())
      {
         if (_completionTask is null)
         {
            _status = AuditOperationStatus.Failed;
            _failureReason = $"{exception.GetType().Name}: {exception.Message}";
         }
      }
   }

   /// <inheritdoc />
   public void MarkCancelled()
   {
      using (_gate.EnterScope())
      {
         if (_completionTask is null)
         {
            _status = AuditOperationStatus.Cancelled;
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<AuditOperationSummary> CompleteAsync(CancellationToken ct = default)
   {
      TimeSpan duration;
      int childCount;
      AuditOperationStatus finalStatus;
      string? failureReason;
      KeyValuePair<string, string?>[] detailsSnapshot;
      TaskCompletionSource<AuditOperationSummary> tcs;

      using (_gate.EnterScope())
      {
         if (_completionTask is not null)
         {
            return new ValueTask<AuditOperationSummary>(_completionTask);
         }

         duration = _timeProvider.GetElapsedTime(_startTimestamp);
         childCount = ChildEventCount;

         if (_status == AuditOperationStatus.InProgress)
         {
            _status = AuditOperationStatus.Succeeded;
         }

         finalStatus = _status;
         failureReason = _failureReason;
         detailsSnapshot = _details.Count == 0 ? [] : [.. _details];

         tcs = new TaskCompletionSource<AuditOperationSummary>(TaskCreationOptions.RunContinuationsAsynchronously);
         Volatile.Write(ref _completionTask, tcs.Task);
      }

      var operationTraceId = _activity?.TraceId.ToString();

      if (_activity is not null)
      {
         _activity.SetTag("audit.operation.status", finalStatus.ToFastString());
         _activity.Dispose();
      }

      UnwindCompletedOperations();
      _ambientGuard.Dispose();

      _ = ExecuteCompletionAsync(tcs, duration, childCount, finalStatus, failureReason, detailsSnapshot, operationTraceId, ct);
      return new ValueTask<AuditOperationSummary>(tcs.Task);
   }

   /// <inheritdoc />
   public ValueTask DisposeAsync()
   {
      Task<AuditOperationSummary>? existing;

      using (_gate.EnterScope())
      {
         existing = _completionTask;
      }

      var task = existing is not null
         ? new ValueTask<AuditOperationSummary>(existing)
         : CompleteAsync();

      if (task.IsCompletedSuccessfully)
      {
         return ValueTask.CompletedTask;
      }

      return AwaitDisposeAsync(task);

      static async ValueTask AwaitDisposeAsync(ValueTask<AuditOperationSummary> pending)
         => await pending.ConfigureAwait(false);
   }

   private async Task ExecuteCompletionAsync(
      TaskCompletionSource<AuditOperationSummary> tcs,
      TimeSpan duration,
      int childCount,
      AuditOperationStatus finalStatus,
      string? failureReason,
      KeyValuePair<string, string?>[] detailsSnapshot,
      string? operationTraceId,
      CancellationToken ct)
   {
      try
      {
         var summary = await CompleteCoreAsync(
            duration,
            childCount,
            finalStatus,
            failureReason,
            detailsSnapshot,
            operationTraceId,
            ct).ConfigureAwait(false);

         tcs.TrySetResult(summary);
      }
      catch (OperationCanceledException ex)
      {
         tcs.TrySetCanceled(ex.CancellationToken);
      }
      catch (Exception ex)
      {
         tcs.TrySetException(ex);
      }
   }

   private async Task<AuditOperationSummary> CompleteCoreAsync(
      TimeSpan duration,
      int childCount,
      AuditOperationStatus finalStatus,
      string? failureReason,
      KeyValuePair<string, string?>[] detailsSnapshot,
      string? operationTraceId,
      CancellationToken ct)
   {
      var summary = new AuditOperationSummary(
         OperationId,
         ParentOperationId,
         OperationName,
         Scope,
         _actorId,
         _targetId,
         finalStatus,
         childCount,
         duration,
         failureReason);

      var previousOperation = ActiveOperation.Value;
      ActiveOperation.Value = null;

      try
      {
         using (AuditAmbientContext.Push(
            actorId: _actorId,
            traceId: operationTraceId,
            correlationId: OperationId.Value.ToString("N", CultureInfo.InvariantCulture),
            operationId: OperationId))
         {
            var suffix = finalStatus switch
            {
               AuditOperationStatus.Failed => ".failed",
               AuditOperationStatus.Cancelled => ".cancelled",
               _ => ".completed"
            };

            var finalSeverity = finalStatus == AuditOperationStatus.Failed && _severity < AuditSeverity.Warning
               ? AuditSeverity.Warning
               : _severity;

            var statusText = finalStatus.ToFastString();
            var durationMs = Math.Round(duration.TotalMilliseconds, 3);
            var message = BuildSummaryMessage(finalStatus, durationMs, childCount, failureReason);

            AuditExtraFieldsAction fields = (ref AuditExtraFieldsWriter writer) =>
            {
               writer.Add("operationId", OperationId.Value);
               writer.Add("operationName", OperationName);
               writer.Add("status", statusText);
               writer.Add("durationMs", durationMs);
               writer.Add("childEventCount", childCount);

               if (ParentOperationId.HasValue)
               {
                  writer.Add("parentOperationId", ParentOperationId.Value.Value);
               }

               if (failureReason is not null)
               {
                  writer.Add("error", failureReason);
               }

               for (var i = 0; i < detailsSnapshot.Length; i++)
               {
                  writer.Add("detail_" + detailsSnapshot[i].Key, detailsSnapshot[i].Value);
               }
            };

            SummaryRecord = _recorder is AuditRecorder concreteRecorder
               ? await concreteRecorder.RecordOperationSummaryAsync(
                  eventCode: OperationName + suffix,
                  scopeType: Scope.ScopeType,
                  scopeId: Scope.ScopeId,
                  actorId: _actorId,
                  targetId: _targetId,
                  fields: fields,
                  message: message,
                  severity: finalSeverity,
                  category: _category,
                  ct: ct).ConfigureAwait(false)
               : await _recorder.RecordRawAsync(
                  eventCode: OperationName + suffix,
                  scopeType: Scope.ScopeType,
                  scopeId: Scope.ScopeId,
                  actorId: _actorId,
                  targetId: _targetId,
                  fields: fields,
                  message: message,
                  severity: finalSeverity,
                  category: _category,
                  ct: ct).ConfigureAwait(false);
         }
      }
      finally
      {
         ActiveOperation.Value = previousOperation;
      }

      return summary;
   }

   private static AuditOperationScope? GetActiveOperation()
      => GetActiveOperation(ActiveOperation.Value);

   private static AuditOperationScope? GetActiveOperation(AuditOperationScope? scope)
   {
      while (scope is not null && scope.IsCompleted)
      {
         scope = scope._parent;
      }

      return scope;
   }

   private static void UnwindCompletedOperations()
   {
      var head = ActiveOperation.Value;
      var active = GetActiveOperation(head);

      if (!ReferenceEquals(active, head))
      {
         ActiveOperation.Value = active;
      }
   }

   private string BuildSummaryMessage(
      AuditOperationStatus status,
      double durationMs,
      int childCount,
      string? failureReason)
      => status switch
      {
         AuditOperationStatus.Failed => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' failed after {durationMs:0.##}ms ({childCount} child event(s)): {failureReason}"),
         AuditOperationStatus.Cancelled => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' cancelled after {durationMs:0.##}ms ({childCount} child event(s))"),
         _ => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' completed in {durationMs:0.##}ms ({childCount} child event(s))")
      };
}
