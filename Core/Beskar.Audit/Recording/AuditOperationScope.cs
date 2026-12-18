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

   internal static AuditOperationScope? Current => ActiveOperation.Value;

   private readonly IAuditRecorder _recorder;
   private readonly AuditOperationScope? _parent;
   private readonly IDisposable _ambientGuard;
   private readonly Activity? _activity;
   private readonly long _startTimestamp;
   private readonly Dictionary<string, string?> _details = new(StringComparer.Ordinal);

   private readonly string? _actorId;
   private readonly string? _targetId;
   private readonly string? _category;
   private readonly AuditSeverity _severity;

   private int _childCount;
   private int _completed;
   private AuditOperationStatus _status = AuditOperationStatus.InProgress;
   private string? _failureReason;
   private AuditOperationSummary? _summary;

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
      _parent = ActiveOperation.Value;
      _actorId = actorId;
      _targetId = targetId;
      _category = category;
      _severity = severity;
      _startTimestamp = Stopwatch.GetTimestamp();

      OperationId = AuditOperationId.NewId(timeProvider.GetUtcNow());
      OperationName = operationName;
      Scope = new AuditScopeKey(scopeType, scopeId);

      _ambientGuard = AuditAmbientContext.Push(
         actorId: actorId,
         correlationId: OperationId.Value.ToString("N"),
         operationId: OperationId);

      _activity = enableTracing
         ? AuditActivitySource.StartOperationActivity(operationName, scopeType, scopeId)
         : null;

      ActiveOperation.Value = this;
   }

   internal void IncrementChildCount()
      => Interlocked.Increment(ref _childCount);

   /// <inheritdoc />
   public IAuditOperationScope AddDetail(string key, string? value)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(key);

      _details[key] = value;
      return this;
   }

   /// <inheritdoc />
   public void MarkFailed(string? reason = null)
   {
      _status = AuditOperationStatus.Failed;
      _failureReason = reason;
   }

   /// <summary>Marks this operation as failed using details from <paramref name="exception"/>.</summary>
   public void MarkFailed(Exception exception)
   {
      ArgumentNullException.ThrowIfNull(exception);

      _status = AuditOperationStatus.Failed;
      _failureReason = $"{exception.GetType().Name}: {exception.Message}";
   }

   /// <inheritdoc />
   public void MarkCancelled()
      => _status = AuditOperationStatus.Cancelled;

   /// <inheritdoc />
   public ValueTask<AuditOperationSummary> CompleteAsync(CancellationToken ct = default)
   {
      if (Interlocked.Exchange(ref _completed, 1) != 0)
      {
         return ValueTask.FromResult(_summary!);
      }

      var duration = Stopwatch.GetElapsedTime(_startTimestamp);
      var childCount = ChildEventCount;

      if (_status == AuditOperationStatus.InProgress)
      {
         _status = AuditOperationStatus.Succeeded;
      }

      ActiveOperation.Value = _parent;
      _ambientGuard.Dispose();

      return CompleteCoreAsync(duration, childCount, _status, ct);
   }

   /// <inheritdoc />
   public ValueTask DisposeAsync()
   {
      if (Volatile.Read(ref _completed) != 0)
      {
         return ValueTask.CompletedTask;
      }

      var task = CompleteAsync();

      if (task.IsCompletedSuccessfully)
      {
         return ValueTask.CompletedTask;
      }

      return AwaitDisposeAsync(task);

      static async ValueTask AwaitDisposeAsync(ValueTask<AuditOperationSummary> pending)
         => await pending.ConfigureAwait(false);
   }

   private async ValueTask<AuditOperationSummary> CompleteCoreAsync(
      TimeSpan duration,
      int childCount,
      AuditOperationStatus finalStatus,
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
         _failureReason);

      _summary = summary;

      try
      {
         using (AuditAmbientContext.Push(
            actorId: _actorId,
            correlationId: OperationId.Value.ToString("N"),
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
            var message = BuildSummaryMessage(finalStatus, durationMs, childCount);

            SummaryRecord = await _recorder.RecordRawAsync(
               eventCode: OperationName + suffix,
               scopeType: Scope.ScopeType,
               scopeId: Scope.ScopeId,
               actorId: _actorId,
               targetId: _targetId,
               fields: (ref AuditExtraFieldsWriter writer) =>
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

                  if (_failureReason is not null)
                  {
                     writer.Add("error", _failureReason);
                  }

                  foreach (var entry in _details)
                  {
                     writer.Add("detail_" + entry.Key, entry.Value);
                  }
               },
               message: message,
               severity: finalSeverity,
               category: _category,
               ct: ct).ConfigureAwait(false);
         }
      }
      finally
      {
         _activity?.SetTag("audit.operation.status", finalStatus.ToFastString());
         _activity?.Dispose();
      }

      return summary;
   }

   private string BuildSummaryMessage(AuditOperationStatus status, double durationMs, int childCount)
      => status switch
      {
         AuditOperationStatus.Failed => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' failed after {durationMs:0.##}ms ({childCount} child event(s)): {_failureReason}"),
         AuditOperationStatus.Cancelled => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' cancelled after {durationMs:0.##}ms ({childCount} child event(s))"),
         _ => string.Create(
            CultureInfo.InvariantCulture,
            $"Operation '{OperationName}' completed in {durationMs:0.##}ms ({childCount} child event(s))")
      };
}
