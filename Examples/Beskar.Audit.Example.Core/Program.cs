using System.Globalization;
using System.Text;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Example.Core.Events;
using Beskar.Audit.Example.Core.Hydration;
using Beskar.Audit.Example.Core.Models;
using Beskar.Audit.Example.Core.Streaming;
using Beskar.Audit.Export;
using Beskar.Audit.Generated;
using Beskar.Audit.Governance;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Streaming;
using Beskar.Audit.TimeTravel;
using Microsoft.Extensions.DependencyInjection;

Console.OutputEncoding = Encoding.UTF8;

var userResolver = new UserDirectoryResolver();
var services = new ServiceCollection();

services.AddBeskarAudit(options =>
   {
      options.HashChainMode = AuditHashChainMode.InRecorder;
      options.DefaultLanguage = "en";
   })
   .AddInMemorySink(registerAsReader: true)
   .UseCryptoShredding()
   .AddLiveStream()
   .AddAnomalyRule(AuditThresholdRule.AntiNuke(
      ruleId: "anti-nuke-ban-wave",
      name: "Mass Ban Wave",
      destructiveEventCodes: [MemberBannedEvent.EventCode],
      threshold: 3,
      window: TimeSpan.FromMinutes(1)))
   .AddAlertHandler(new ConsoleAlertHandler())
   .UseAnomalyDetection()
   .AddCachingEntityResolver(userResolver, ttl: TimeSpan.FromMinutes(5), extractors: [.. AuditEventCatalog.CreateEntityExtractors()]);

await using var provider = services.BuildServiceProvider();

var recorder = provider.GetRequiredService<IAuditRecorder>();
var reader = provider.GetRequiredService<IAuditReader>();
var hydratedReader = provider.GetRequiredService<IAuditHydratedReader>();
var redactor = provider.GetRequiredService<IAuditRedactor>();
var protector = provider.GetRequiredService<IAuditPersonalDataProtector>();
var keyStore = provider.GetRequiredService<IAuditSubjectKeyStore>();
var scope = new AuditScopeKey("guild", "guild-42");

Console.WriteLine("=== 1. Source-Generated Recording, Grouped Operations & Auto-Diffs ===");

AuditRecord banRecord;
AuditOperationId raidOpId;
DateTimeOffset beforeSettingsChangeUtc;

using (AuditAmbientContext.Push(actorId: "u-mod", traceId: "trace-9001", clientIp: "198.51.100.42"))
{
   await using var op = recorder.ForGuild("guild-42").BeginOperation("guild.raid_cleanup", actorId: "u-mod");
   raidOpId = op.OperationId;

   banRecord = await recorder.ForGuild("guild-42").MemberBannedAsync(
      actorId: "u-mod",
      memberId: "u-raider",
      memberEmail: "cad.bane@syndicate.example",
      inviteCode: "INV-998877",
      reason: "Raid spam");

   var v0 = default(GuildSettings);
   var v1 = new GuildSettings("Mandalore", 50, false, "mando@beskar.example", "etag-1");
   var v2 = v1 with { MaxMembers = 250, VerificationRequired = true, InternalEtag = "etag-2" };
   var v3 = v2 with { Name = "New Mandalore", MaxMembers = 500, InternalEtag = "etag-3" };

   await recorder.ForGuild("guild-42").RecordDiffAsync("u-owner", "guild-42", in v0, in v1);
   var diff2 = await recorder.ForGuild("guild-42").RecordDiffAsync("u-owner", "guild-42", in v1, in v2);
   beforeSettingsChangeUtc = diff2!.OccurredAtUtc;

   await Task.Delay(15);
   await recorder.ForGuild("guild-42").RecordDiffAsync("u-owner", "guild-42", in v2, in v3);
}

var tree = await reader.GetOperationTreeAsync(raidOpId, scope);
Console.WriteLine($"  Operation '{tree!.Summary!.EventCode}' grouped {tree.Children.Count.ToString(CultureInfo.InvariantCulture)} child events.");
Console.WriteLine($"  Stored payload (PII encrypted, invite last-4 redacted): {banRecord.PayloadJson}");

Console.WriteLine();
Console.WriteLine("=== 2. Compile-Time Multi-Language Rendering (Same Stored Record) ===");
Console.WriteLine($"  [en] {AuditEventCatalog.FormatRecord(banRecord, "en", redactor, protector)}");
Console.WriteLine($"  [de] {AuditEventCatalog.FormatRecord(banRecord, "de-AT", redactor, protector)}");
Console.WriteLine($"  [ja] {AuditEventCatalog.FormatRecordForAcceptLanguage(banRecord, "fr, ja;q=0.9, en;q=0.5", redactor, protector)}");

Console.WriteLine();
Console.WriteLine("=== 3. Zero-N+1 Batch UI Hydration (1 DB Call For Entire Page) ===");

var scopedReader = reader.ForScope(scope);
var hydrated = await hydratedReader.QueryHydratedPageAsync(new AuditQuery
{
   ScopeType = "guild",
   ScopeId = "guild-42",
   SortDirection = AuditSortDirection.Ascending
});

Console.WriteLine($"  Hydrated {hydrated.Items.Count.ToString(CultureInfo.InvariantCulture)} records using only {userResolver.BatchQueryCount.ToString(CultureInfo.InvariantCulture)} batch lookup.");
Console.WriteLine($"  UI line: {hydrated.FormatMessageWithDisplayNames(banRecord)}");

Console.WriteLine();
Console.WriteLine("=== 4. Point-in-Time Time-Travel & Field History ===");

var snapshotAtV2 = await scopedReader.ReconstructStateAtAsync(scope, "guild-42", beforeSettingsChangeUtc, protector: protector);
var delta = await scopedReader.CompareStatesAsync(scope, "guild-42", beforeSettingsChangeUtc, DateTimeOffset.UtcNow.AddSeconds(1), protector: protector);
var maxMembersHistory = await scopedReader.GetFieldHistoryAsync(scope, "guild-42", "maxMembers");

Console.WriteLine($"  State at v2: {snapshotAtV2.ToJson()}");
Console.WriteLine($"  Changed fields v2 -> latest: {string.Join(", ", delta.ChangedFields.Keys)}");
Console.WriteLine($"  maxMembers history points: {maxMembersHistory.Count.ToString(CultureInfo.InvariantCulture)}");

Console.WriteLine();
Console.WriteLine("=== 5. GDPR Crypto-Shredding + Offline ECDSA P-256 Chain Proof ===");

using var ecdsaSigner = new EcdsaAuditCheckpointSigner("audit-es256-2026");
var latestRecord = hydrated.Items[^1];
var checkpoint = AuditChainVerifier.CreateCheckpoint(scope, latestRecord.ScopeSequence, latestRecord.Hash, ecdsaSigner);

keyStore.ShredSubject("u-raider");

var decodedAfterShred = banRecord.TryReadPayload<MemberBannedEvent>(out var afterShred, protector: protector);

var chainProof = await AuditChainVerifier.VerifyAsync(
   scopedReader.QueryAsync(new AuditQuery { SortDirection = AuditSortDirection.Ascending, Limit = 0 }),
   checkpoint,
   ecdsaSigner);

Console.WriteLine($"  Decrypted email AFTER GDPR shred: {(decodedAfterShred ? afterShred.MemberEmail : "<unreadable>")}");
Console.WriteLine($"  Hash chain + ECDSA signature valid AFTER shred: {chainProof.IsValid} ({chainProof.VerifiedCount.ToString(CultureInfo.InvariantCulture)} verified)");

Console.WriteLine();
Console.WriteLine("=== 6. Real-Time Anti-Nuke Anomaly Detection ===");

await recorder.ForGuild("guild-42").MemberBannedAsync("u-mod", "u-spam-1", "s1@bad.test", "INV-111111", "Spam 1");
await recorder.ForGuild("guild-42").MemberBannedAsync("u-mod", "u-spam-2", "s2@bad.test", "INV-222222", "Spam 2");

Console.WriteLine();
Console.WriteLine("=== 7. SIEM (CEF:0) Export Preview ===");

using var cefStream = new MemoryStream();
await AuditExporter.ExportAsync(
   scopedReader.QueryAsync(new AuditQuery { Limit = 2, SortDirection = AuditSortDirection.Ascending }),
   cefStream,
   new AuditExportOptions { Format = AuditExportFormat.Cef });

Console.WriteLine(Encoding.UTF8.GetString(cefStream.ToArray()).TrimEnd());
