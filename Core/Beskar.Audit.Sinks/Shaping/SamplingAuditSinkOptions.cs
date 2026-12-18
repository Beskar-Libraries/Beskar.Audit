using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.Sinks.Shaping;

/// <summary>
/// Configuration options controlling probabilistic and trace-consistent audit event sampling.
/// </summary>
public sealed class SamplingAuditSinkOptions
{
   /// <summary>Records with severity greater than or equal to this level are always retained (default: <see cref="AuditSeverity.Notice"/>).</summary>
   public AuditSeverity AlwaysKeepMinSeverity { get; set; } = AuditSeverity.Notice;

   /// <summary>Default sample rate (<c>0.0</c> to <c>1.0</c>) for records below <see cref="AlwaysKeepMinSeverity"/>.</summary>
   public double DefaultSampleRate { get; set; } = 0.1;

   /// <summary>Optional per-severity sample rate overrides (for example, <c>Trace = 0.05</c>).</summary>
   public Dictionary<AuditSeverity, double> SeveritySampleRates { get; } = [];

   /// <summary>Optional per-event-code sample rate overrides taking precedence over severity rates.</summary>
   public Dictionary<string, double> EventCodeSampleRates { get; } = new(StringComparer.Ordinal);

   /// <summary>
   /// Optional deterministic key selector (for example, <c>r =&gt; r.CorrelationId ?? r.TraceId</c>)
   /// ensuring all events sharing the same trace or request are sampled consistently together.
   /// </summary>
   public Func<AuditRecord, string?>? DeterministicKeySelector { get; set; }
}
