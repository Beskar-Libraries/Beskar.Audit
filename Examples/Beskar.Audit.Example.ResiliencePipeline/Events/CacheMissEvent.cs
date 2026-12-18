using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.ResiliencePipeline.Events;

[AuditEvent(
   "cache.miss",
   Category = "cache",
   Severity = AuditSeverity.Trace,
   Template = "Cache miss on key {CacheKey}")]
public readonly partial record struct CacheMissEvent(
   [property: AuditScope("cluster")] string ClusterId,
   string CacheKey);
