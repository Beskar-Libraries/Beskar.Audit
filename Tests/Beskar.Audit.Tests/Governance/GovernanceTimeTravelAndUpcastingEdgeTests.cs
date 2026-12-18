using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Governance;
using Beskar.Audit.Hydration;
using Beskar.Audit.Localization;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.TimeTravel;
using Beskar.Audit.Upcasting;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Tests.Governance;

public sealed class GovernanceTimeTravelAndUpcastingEdgeTests
{
   [Test]
   public async Task AuditingAuditReaderRecordsMetaAuditOnCountAsync()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = clock });

      await recorder.RecordRawAsync("guild.member.kicked", "guild", "g-1", "u-mod", "u-target");

      var auditedReader = sink.WithReadAuditing(recorder, static () => "auditor-1");
      var count = await auditedReader.CountAsync(new AuditQuery { ActorId = "u-mod" });

      var metaReads = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "audit_access",
         EventCodes = ["audit.log.queried"]
      });

      await Assert.That(count).IsEqualTo(1);
      await Assert.That(metaReads.Items.Count).IsEqualTo(1);
   }

   [Test]
   public async Task AuditReaderPagingHandlesIntMaxValueLimitWithoutOverflowOrOom()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = clock });

      await recorder.RecordRawAsync("ev.1", "guild", "g-1");
      await recorder.RecordRawAsync("ev.2", "guild", "g-1");

      var page = await AuditReaderPaging.QueryPageCoreAsync(sink, new AuditQuery { Limit = int.MaxValue });

      await Assert.That(page.Items.Count).IsEqualTo(2);
      await Assert.That(page.HasMore).IsFalse();
   }

   [Test]
   public async Task LiveStreamGlobalScopeFilterDeliversOnlyGlobalRecords()
   {
      var clock = new DeterministicTimeProvider();
      using var stream = new AuditLiveStream();
      using var cts = new CancellationTokenSource();

      var subscription = stream.SubscribeAsync(scopeFilter: AuditScopeKey.Global, ct: cts.Token);

      var scopedRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "tenant.secret",
         EventVersion = 1,
         Category = "tenant",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-private"
      };

      var globalRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow().AddSeconds(1)),
         OccurredAtUtc = clock.GetUtcNow().AddSeconds(1),
         EventCode = "system.global",
         EventVersion = 1,
         Category = "system",
         Severity = AuditSeverity.Info
      };

      await stream.WriteAsync(scopedRecord);
      await stream.WriteAsync(globalRecord);

      stream.Dispose();

      var received = new List<AuditRecord>();

      await foreach (var item in subscription)
      {
         received.Add(item);
      }

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].EventCode).IsEqualTo("system.global");
   }

   [Test]
   public async Task TimeTravelDoesNotUnDeleteEntityOnSubsequentEmptyPayloadEvent()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = clock });

      await recorder.RecordRawAsync(
         "role.created",
         "guild",
         "g-1",
         targetId: "role-1",
         fields: static (ref AuditExtraFieldsWriter w) => w.Add("name", "Moderator"));

      clock.Advance(TimeSpan.FromMinutes(1));
      await recorder.RecordRawAsync("role.deleted", "guild", "g-1", targetId: "role-1");

      clock.Advance(TimeSpan.FromMinutes(1));
      await recorder.RecordRawAsync("role.viewed", "guild", "g-1", targetId: "role-1");

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(
         sink,
         new AuditScopeKey("guild", "g-1"),
         "role-1",
         clock.GetUtcNow());

      await Assert.That(snapshot.IsDeleted).IsTrue();
   }

   [Test]
   public async Task TimeTravelMasksNestedEncryptedPersonalDataWhenNoProtectorProvided()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "user.profile.updated",
         EventVersion = 1,
         Category = "user",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-1",
         TargetId = "u-1",
         PayloadJson = """{"contact":{"email":"enc:v1:user-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"""
      };

      await sink.WriteAsync(record);

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(
         sink,
         new AuditScopeKey("tenant", "t-1"),
         "u-1",
         clock.GetUtcNow(),
         protector: null);

      var json = snapshot.ToJson();

      await Assert.That(json).DoesNotContain("enc:v1:user-1:");
   }

   [Test]
   public async Task UpcasterPipelineDoesNotOvershootRequestedTargetVersion()
   {
      var pipeline = new AuditUpcasterPipeline();
      pipeline.Register(new DelegateAuditEventUpcaster(
         "pay.charged",
         fromVersion: 1,
         toVersion: 3,
         static _ => """{"version":3}"""u8.ToArray()));

      var v1Payload = """{"version":1}"""u8.ToArray();
      var result = pipeline.Upcast("pay.charged", currentVersion: 1, targetVersion: 2, v1Payload);
      var text = Encoding.UTF8.GetString(result.Span);

      await Assert.That(text).DoesNotContain("\"version\":3");
   }

   [Test]
   public async Task AcceptLanguageDoesNotPromoteMalformedQualityToTopPriority()
   {
      var resolved = AuditLanguage.NegotiateAcceptLanguage("fr;q=abc, de;q=0.8", ["fr", "de"], defaultLanguage: "en");

      await Assert.That(resolved).IsEqualTo("de");
   }

   [Test]
   public async Task HydrationDisplayNameReplacementDoesNotDoubleSubstitute()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = clock });

      await recorder.RecordRawAsync(
         "guild.role.changed",
         "guild",
         "g-1",
         actorId: "user-100",
         targetId: "2",
         message: "user-100 updated 2");

      var resolver = new DelegateEntityResolver("user", static ids =>
      {
         var map = new Dictionary<string, AuditResolvedEntity>(StringComparer.Ordinal);

         foreach (var id in ids)
         {
            if (id == "user-100")
            {
               map[id] = new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "Admin (id: 2)" };
            }
            else if (id == "2")
            {
               map[id] = new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "Bob" };
            }
         }

         return map;
      });

      var hydrator = new AuditBatchHydrator(
         [resolver],
         [AuditEntityIdExtractors.Actor("user"), AuditEntityIdExtractors.Target("user")]);

      var hydrated = await sink.QueryHydratedPageAsync(new AuditQuery(), hydrator);
      var formatted = hydrated.FormatMessageWithDisplayNames(hydrated.Items[0]);

      await Assert.That(formatted).IsEqualTo("Admin (id: 2) updated Bob");
   }

   [Test]
   public async Task CallingUseAnomalyDetectionTwiceDoesNotDoubleDispatchEvents()
   {
      var alerts = new RecordingAlertHandler();
      var services = new ServiceCollection();

      services.AddBeskarAudit()
         .AddAnomalyRule(AuditThresholdRule.AntiNuke("nuke", "Anti-Nuke", ["channel.delete"], threshold: 4, window: TimeSpan.FromMinutes(1)))
         .AddAlertHandler(alerts)
         .UseAnomalyDetection()
         .UseAnomalyDetection();

      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      await recorder.RecordRawAsync("channel.delete", "guild", "g-1", actorId: "u-1");
      await recorder.RecordRawAsync("channel.delete", "guild", "g-1", actorId: "u-1");

      await Assert.That(alerts.Alerts.Count).IsEqualTo(0);
   }
}
