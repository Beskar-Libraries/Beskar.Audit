using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Example.TimeTravel.Infrastructure;
using Beskar.Audit.Example.TimeTravel.Models;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.TimeTravel;

var day1 = new DateTimeOffset(2026, 6, 1, 9, 0, 0, TimeSpan.Zero);
var clock = new TimelineClock(day1);

using var keyStore = new InMemoryAuditSubjectKeyStore();
var protector = new AesGcmAuditPersonalDataProtector(keyStore);
var store = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);

var recorder = new AuditRecorder(
   store,
   new AuditRecorderOptions
   {
      TimeProvider = clock,
      HashChainMode = AuditHashChainMode.InRecorder
   },
   hasher: Sha256AuditHasher.Instance,
   hashStateStore: new InMemoryAuditHashStateStore(),
   personalDataProtector: protector);

var scope = new AuditScopeKey("account", "acct-42");

Console.WriteLine("=== 1. Recording a 5-Day Subscription Lifecycle (Create -> Upgrade -> Incident -> Recovery -> Delete) ===");

var v0 = default(SubscriptionState);
var v1 = new SubscriptionState("Starter", 5, 49m, "eu-central", "cto@stark.example", "etag-1");
var v2 = v1 with { Plan = "Growth", Seats = 25, MonthlyUsd = 199m, LastSyncedEtag = "etag-2" };
var v3 = v2 with { Plan = "Free", Seats = 1, MonthlyUsd = 0m, Region = "us-east", LastSyncedEtag = "etag-3" };
var v4 = v3 with { Plan = "Enterprise", Seats = 100, MonthlyUsd = 899m, Region = "eu-central", LastSyncedEtag = "etag-4" };

await recorder.RecordDiffAsync("account", "acct-42", "u-founder", "acct-42", in v0, in v1, message: "Created Starter subscription");

clock.Advance(TimeSpan.FromDays(1));
var day2 = clock.GetUtcNow();
await recorder.RecordDiffAsync("account", "acct-42", "u-sales", "acct-42", in v1, in v2, message: "Upgraded to Growth");

clock.Advance(TimeSpan.FromDays(1));
var day3 = clock.GetUtcNow();
await recorder.RecordDiffAsync("account", "acct-42", "svc-billing-bug", "acct-42", in v2, in v3, message: "Accidental downgrade");

clock.Advance(TimeSpan.FromDays(1));
var day4 = clock.GetUtcNow();
await recorder.RecordDiffAsync("account", "acct-42", "u-oncall", "acct-42", in v3, in v4, message: "Restored to Enterprise");

clock.Advance(TimeSpan.FromDays(1));
var day5 = clock.GetUtcNow();
await recorder.RecordRawAsync(
   "saas.subscription.deleted",
   scopeType: "account",
   scopeId: "acct-42",
   actorId: "u-founder",
   targetId: "acct-42",
   message: "Account closed",
   severity: AuditSeverity.Warning);

Console.WriteLine($"  Recorded {store.Count.ToString(CultureInfo.InvariantCulture)} chained lifecycle events across 5 days.");

Console.WriteLine();
Console.WriteLine("=== 2. Point-in-Time State Reconstruction (Time-Travel) ===");

var atDay2 = await store.ReconstructStateAtAsync(scope, "acct-42", day2, protector: protector);
var atDay3 = await store.ReconstructStateAtAsync(scope, "acct-42", day3, protector: protector);
var atDay4 = await store.ReconstructStateAtAsync(scope, "acct-42", day4, protector: protector);
var atDay5 = await store.ReconstructStateAtAsync(scope, "acct-42", day5, protector: protector);

Console.WriteLine($"  Day 2 (healthy):  {atDay2.ToJson()}");
Console.WriteLine($"  Day 3 (incident): {atDay3.ToJson()}");
Console.WriteLine($"  Day 4 (restored): {atDay4.ToJson()}");
Console.WriteLine($"  Day 5 (deleted):  isDeleted={atDay5.IsDeleted}, deletedAt={atDay5.DeletedAtUtc:yyyy-MM-dd}");

Console.WriteLine();
Console.WriteLine("=== 3. Comparing Any Two Points in Time (Day 2 vs Day 3 Incident) ===");

var incidentDelta = await store.CompareStatesAsync(scope, "acct-42", day2, day3, protector: protector);

foreach (var change in incidentDelta.ChangedFields)
{
   Console.WriteLine($"  {change.Key,-12}: {change.Value.Before?.RawJson ?? "null"} -> {change.Value.After?.RawJson ?? "null"}");
}

Console.WriteLine();
Console.WriteLine("=== 4. Single-Field Mutation Timeline ('seats') ===");

var seatHistory = await store.GetFieldHistoryAsync(scope, "acct-42", "seats");

foreach (var point in seatHistory)
{
   Console.WriteLine(string.Create(
      CultureInfo.InvariantCulture,
      $"  {point.OccurredAtUtc:yyyy-MM-dd} | actor={point.ActorId,-15} | {point.Before?.RawJson ?? "null"} -> {point.After?.RawJson ?? "null"}"));
}

Console.WriteLine();
Console.WriteLine("=== 5. Privacy-Aware Replay (Masked -> Decrypted -> GDPR Shredded) ===");

var maskedReplay = await store.ReconstructStateAtAsync(scope, "acct-42", day4, protector: null);
var hasMasked = maskedReplay.TryGetField("billingContactEmail", out var maskedEmail);
var hasClear = atDay4.TryGetField("billingContactEmail", out var clearEmail);

keyStore.ShredSubject("acct-42");

var shreddedReplay = await store.ReconstructStateAtAsync(scope, "acct-42", day4, protector: protector);
var hasErased = shreddedReplay.TryGetField("billingContactEmail", out var erasedEmail);

Console.WriteLine($"  Without protector: {(hasMasked ? maskedEmail.RawJson : "<missing>")}");
Console.WriteLine($"  Authorized replay: {(hasClear ? clearEmail.RawJson : "<missing>")}");
Console.WriteLine($"  After GDPR shred:  {(hasErased ? erasedEmail.RawJson : "<missing>")}");
Console.WriteLine($"  Hash chain valid after shred: {(await store.VerifyChainAsync(scope)).IsValid}");
