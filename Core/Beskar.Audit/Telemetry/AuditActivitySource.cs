using System.Diagnostics;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Telemetry;

/// <summary>
/// OpenTelemetry-compatible <see cref="ActivitySource"/> for tracing audit record writes and operations.
/// </summary>
public static class AuditActivitySource
{
   /// <summary>Canonical OpenTelemetry activity source name.</summary>
   public const string Name = "Beskar.Audit";

   /// <summary>Instrumentation version emitted on traces.</summary>
   public const string Version = "1.0.0";

   /// <summary>Shared <see cref="ActivitySource"/> instance for Beskar.Audit.</summary>
   public static ActivitySource Instance { get; } = new(Name, Version);

   /// <summary>Starts a producer span for an audit record write when listeners are attached.</summary>
   public static Activity? StartRecordActivity(
      string eventCode,
      AuditSeverity severity,
      string? scopeType,
      string? scopeId)
   {
      if (!Instance.HasListeners())
      {
         return null;
      }

      // ReSharper disable once ExplicitCallerInfoArgument
      var activity = Instance.StartActivity("beskar.audit.record", ActivityKind.Internal);

      if (activity is null)
      {
         return null;
      }

      activity.SetTag("audit.event.code", eventCode);
      activity.SetTag("audit.severity", severity.ToFastString());

      if (!string.IsNullOrEmpty(scopeType))
      {
         activity.SetTag("audit.scope.type", scopeType);
      }

      if (!string.IsNullOrEmpty(scopeId))
      {
         activity.SetTag("audit.scope.id", scopeId);
      }

      return activity;
   }

   /// <summary>Starts an activity span representing a grouped audit operation scope when listeners are attached.</summary>
   public static Activity? StartOperationActivity(
      string operationName,
      string? scopeType,
      string? scopeId)
   {
      if (!Instance.HasListeners())
      {
         return null;
      }

      // ReSharper disable once ExplicitCallerInfoArgument
      var activity = Instance.StartActivity("beskar.audit.operation", ActivityKind.Internal);

      if (activity is null)
      {
         return null;
      }

      activity.SetTag("audit.operation.name", operationName);

      if (!string.IsNullOrEmpty(scopeType))
      {
         activity.SetTag("audit.scope.type", scopeType);
      }

      if (!string.IsNullOrEmpty(scopeId))
      {
         activity.SetTag("audit.scope.id", scopeId);
      }

      return activity;
   }
}
