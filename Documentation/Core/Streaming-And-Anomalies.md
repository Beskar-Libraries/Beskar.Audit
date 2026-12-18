# Streaming & Anomalies

## Live Streaming (`AuditLiveStream`)

Non-blocking in-process pub/sub hub implementing `IAuditLiveStream` and `IAuditSink`. Each subscriber gets a bounded `Channel<AuditRecord>` configured with `DropOldest` so slow dashboards never stall audit recording.

```csharp
services.AddBeskarAudit()
   .AddInMemorySink(registerAsReader: true)
   .AddLiveStream(defaultSubscriberCapacity: 256);

await foreach (var record in liveStream.SubscribeAsync(
   scopeFilter: new AuditScopeKey("tenant", "alpha"),
   minSeverity: AuditSeverity.Warning,
   ct: ct))
{
   // stream to SSE / SignalR / WebSocket
}
```

## Real-Time Anomaly Detection (`AuditAnomalyEngine`)

Evaluates every incoming `AuditRecord` against `IAuditAnomalyRule` instances, keeps recent alerts in a bounded O(1) `CircularBuffer<AuditAlert>`, dispatches `IAuditAlertHandler`s (or `DelegateAuditAlertHandler`), and optionally persists triggered anomalies as `security.anomaly.detected` audit records (with self-recursion suppression).

```csharp
services.AddBeskarAudit()
   .AddInMemorySink(registerAsReader: true)
   .AddAnomalyRule(AuditThresholdRule.AntiNuke("anti-nuke", "Mass Ban", ["guild.member.banned"], threshold: 5))
   .AddAnomalyRule(AuditThresholdRule.CredentialStuffing("brute", "Credential Stuffing", "auth.login.failed", threshold: 10))
   .AddAnomalyRule(new AuditThresholdRule(
      ruleId: "priv-burst",
      name: "Privilege Burst",
      predicate: static r => r.EventCode == "iam.permission.granted",
      threshold: 3,
      window: TimeSpan.FromMinutes(1),
      groupBy: AuditRuleGroupBy.TargetInScope,
      cooldown: TimeSpan.FromMinutes(2)))
   .AddAlertHandler(new SocAlertHandler())
   .UseAnomalyDetection(maxRecentAlerts: 200);
```

### Grouping Dimensions (`AuditRuleGroupBy`)

| Value | Window Key |
| --- | --- |
| `ActorInScope` | `ScopeKey + ActorId` (default for `AntiNuke`) |
| `ActorGlobal` | `ActorId` across all scopes |
| `Scope` | `ScopeKey` |
| `ClientIp` | `ClientIp` (default for `CredentialStuffing`) |
| `TargetInScope` | `ScopeKey + TargetId` |
| `Global` | Single global counter |

See [Beskar.Audit.Example.SecurityOps](../../Examples/Beskar.Audit.Example.SecurityOps/Program.cs).
