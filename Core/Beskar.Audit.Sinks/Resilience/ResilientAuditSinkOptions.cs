namespace Beskar.Audit.Sinks.Resilience;

/// <summary>
/// Configuration options for <see cref="ResilientAuditSink"/> retries, circuit breaking, and disk WAL fallback.
/// </summary>
public sealed class ResilientAuditSinkOptions
{
   /// <summary>Maximum number of retry attempts after an initial transient failure (default: <c>3</c>).</summary>
   public int MaxRetries { get; set; } = 3;

   /// <summary>Initial backoff delay before the first retry (doubles on each subsequent retry).</summary>
   public TimeSpan BaseRetryDelay { get; set; } = TimeSpan.FromMilliseconds(50);

   /// <summary>Consecutive failed write operations required to trip the circuit breaker open.</summary>
   public int CircuitBreakerFailureThreshold { get; set; } = 5;

   /// <summary>Duration the circuit breaker remains open before permitting a half-open probe.</summary>
   public TimeSpan CircuitBreakerOpenDuration { get; set; } = TimeSpan.FromSeconds(15);

   /// <summary>
   /// Optional local disk directory for a durable NDJSON Write-Ahead Log fallback whenever the primary sink fails
   /// or the circuit breaker is open.
   /// </summary>
   public string? FallbackWalDirectory { get; set; }

   /// <summary>Logical name reported in retry and error callbacks.</summary>
   public string SinkName { get; set; } = "primary";

   /// <summary>Time source used to evaluate circuit-breaker windows.</summary>
   public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

   /// <summary>Optional callback invoked before each retry attempt with sink name and attempt number.</summary>
   public Action<string, int>? OnRetry { get; set; }

   /// <summary>Optional callback invoked whenever a primary sink attempt fails.</summary>
   public Action<string, Exception>? OnError { get; set; }

   /// <summary>Optional callback invoked when records are spilled to the local disk WAL fallback.</summary>
   public Action<Exception>? OnFallbackSpill { get; set; }
}
