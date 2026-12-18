using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Example.Upcasting.Events;
using Beskar.Audit.Example.Upcasting.Upcasters;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();

services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink(registerAsReader: true)
   .AddUpcaster(new PaymentChargedV1ToV2Upcaster())
   .AddUpcaster(new PaymentChargedV2ToV3Upcaster());

await using var provider = services.BuildServiceProvider();

var sink = provider.GetRequiredService<IAuditSink>();
var reader = provider.GetRequiredService<IAuditReader>();
var recorder = provider.GetRequiredService<IAuditRecorder>();
var hasher = provider.GetRequiredService<IAuditHasher>();
var hashState = provider.GetRequiredService<IAuditHashStateStore>();
var upcaster = provider.GetRequiredService<IAuditUpcasterPipeline>();

var scope = new AuditScopeKey("tenant", "acme");

Console.WriteLine("=== 1. Sealing Immutable Historical v1 (2022) & v2 (2024) Records in Hash Chain ===");

var v1Draft = new AuditRecord
{
   Id = AuditRecordId.NewId(new DateTimeOffset(2022, 3, 15, 10, 0, 0, TimeSpan.Zero)),
   OccurredAtUtc = new DateTimeOffset(2022, 3, 15, 10, 0, 0, TimeSpan.Zero),
   EventCode = PaymentChargedEvent.EventCode,
   EventVersion = 1,
   Category = "billing",
   Severity = AuditSeverity.Notice,
   ScopeType = "tenant",
   ScopeId = "acme",
   ActorId = "svc-checkout",
   PayloadJson = """{"tenantId":"acme","actorId":"svc-checkout","customerName":"Ada Lovelace","amountCents":4999}"""
};

var h1 = hasher.ComputeRecordHash(v1Draft, AuditSequenceNumber.First, AuditHash.Genesis);
await sink.WriteAsync(v1Draft.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1));

var v2Draft = new AuditRecord
{
   Id = AuditRecordId.NewId(new DateTimeOffset(2024, 7, 20, 14, 30, 0, TimeSpan.Zero)),
   OccurredAtUtc = new DateTimeOffset(2024, 7, 20, 14, 30, 0, TimeSpan.Zero),
   EventCode = PaymentChargedEvent.EventCode,
   EventVersion = 2,
   Category = "billing",
   Severity = AuditSeverity.Notice,
   ScopeType = "tenant",
   ScopeId = "acme",
   ActorId = "svc-checkout",
   PayloadJson = """{"tenantId":"acme","actorId":"svc-checkout","customerFirstName":"Grace","customerLastName":"Hopper","amountCents":12500}"""
};

var h2 = hasher.ComputeRecordHash(v2Draft, new AuditSequenceNumber(2), h1);
await sink.WriteAsync(v2Draft.WithChainStamp(new AuditSequenceNumber(2), h1, h2));

hashState.SetHead(scope, new AuditChainHead(new AuditSequenceNumber(2), h2));

await recorder.ForTenant("acme").PaymentChargedAsync(
   actorId: "svc-checkout",
   customerFirstName: "Alan",
   customerLastName: "Turing",
   amount: 299.50m,
   currency: "EUR");

Console.WriteLine("  Stored 3 records: v1 (customerName + amountCents), v2 (split names + amountCents), v3 (current schema).");

Console.WriteLine();
Console.WriteLine("=== 2. Reading All Historical Records Through Chained v1 -> v2 -> v3 Upcaster ===");

var page = await reader.QueryPageAsync(new AuditQuery
{
   ScopeType = "tenant",
   ScopeId = "acme",
   SortDirection = AuditSortDirection.Ascending
});

foreach (var record in page.Items)
{
   var upcastedUtf8 = upcaster.Upcast(
      record.EventCode,
      record.EventVersion,
      PaymentChargedEvent.EventVersion,
      record.PayloadUtf8);

   if (!PaymentChargedEvent.TryReadPayloadJson(upcastedUtf8.Span, out var typed))
   {
      throw new InvalidOperationException($"Failed to decode upcasted payload for record {record.Id}.");
   }

   Console.WriteLine(string.Create(
      CultureInfo.InvariantCulture,
      $"  [Stored v{record.EventVersion} -> Read v{PaymentChargedEvent.EventVersion}] {typed.FormatMessage(DefaultAuditRedactor.Instance)}"));
   Console.WriteLine($"     Raw stored JSON:  {record.PayloadJson}");
   Console.WriteLine($"     Upcasted v3 JSON: {Encoding.UTF8.GetString(upcastedUtf8.Span)}");
}

Console.WriteLine();
Console.WriteLine("=== 3. Hash-Chain Immutability Proof ===");

var verification = await reader.VerifyChainAsync(scope);
Console.WriteLine($"  Original immutable chain across v1, v2, and v3 records valid={verification.IsValid} ({verification.VerifiedCount.ToString(CultureInfo.InvariantCulture)} verified).");
