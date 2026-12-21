using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Governance;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Streaming;
using Beskar.Audit.Telemetry;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.TimeTravel;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Tests;

public sealed class CoreAuditRegressionTests
{
   [Test]
   public async Task AuditRecordCopiesExactLengthCallerByteArraysInsteadOfAliasing()
   {
      var raw = Encoding.UTF8.GetBytes("""{"v":1}""");
      var extra = Encoding.UTF8.GetBytes("""{"e":2}""");

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.UtcNow,
         EventCode = "alias.test",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadUtf8 = raw,
         ExtraUtf8 = extra
      };

      Array.Fill(raw, (byte)'X');
      Array.Fill(extra, (byte)'Y');

      await Assert.That(record.PayloadJson).IsEqualTo("""{"v":1}""");
      await Assert.That(record.ExtraJson).IsEqualTo("""{"e":2}""");
   }

   [Test]
   public async Task AuditRecordSettingBothPayloadPropertiesDoesNotLeaveStaleCachedRepresentation()
   {
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.UtcNow,
         EventCode = "both.payload",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadUtf8 = """{"old":1}"""u8.ToArray(),
         PayloadJson = """{"new":2}""",
         ExtraJson = string.Empty
      };

      await Assert.That(record.PayloadJson).IsEqualTo("""{"new":2}""");
      await Assert.That(Encoding.UTF8.GetString(record.PayloadUtf8.Span)).IsEqualTo("""{"new":2}""");
      await Assert.That(record.ExtraJson).IsNull();
      await Assert.That(record.ExtraUtf8.IsEmpty).IsTrue();
   }

   [Test]
   public async Task MultiSinkPartialFailureInRecorderModeAdvancesHashHeadAndPreservesCommittedChain()
   {
      var durableStore = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var failSecondary = true;
      var flakySecondary = new CustomCallbackSink(
         onWrite: (_, _) => failSecondary ? throw new IOException("Secondary failure.") : ValueTask.CompletedTask);

      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddSink(durableStore)
         .AddSink(flakySecondary);

      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      await Assert.That(async () => await recorder.RecordRawAsync("partial.one", "guild", "g-1")).Throws<IOException>();

      failSecondary = false;
      await recorder.RecordRawAsync("partial.two", "guild", "g-1");

      var verification = await durableStore.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

      await Assert.That(durableStore.Count).IsEqualTo(2);
      await Assert.That(verification.IsValid).IsTrue();
      await Assert.That(verification.VerifiedCount).IsEqualTo(2);
   }

   [Test]
   public async Task EcdsaSignerRejectsExplicitCurveAndPublicKeyPassedToFromPrivateKeyPem()
   {
      using var validSigner = new EcdsaAuditCheckpointSigner("valid-key");
      var publicPem = validSigner.ExportPublicKeyPem();

      await Assert.That(() => EcdsaAuditCheckpointSigner.FromPrivateKeyPem(publicPem)).Throws<ArgumentException>();

      using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var explicitParams = p256.ExportExplicitParameters(includePrivateParameters: true);
      using var explicitKey = ECDsa.Create(explicitParams);

      await Assert.That(() => new EcdsaAuditCheckpointSigner(explicitKey, "explicit-key")).Throws<ArgumentException>();
   }

   [Test]
   public async Task UntypedScopeIsolationPreventsCrossScopeTypeLeaksAcrossReaderLiveStreamTimeTravelAndOps()
   {
      var clock = new DeterministicTimeProvider();
      var store = new InMemoryAuditSink();
      var stream = new AuditLiveStream();
      var recorder = new AuditRecorder(
         store,
         new AuditRecorderOptions { TimeProvider = clock });

      var untyped = await recorder.RecordRawAsync(
         "item.updated",
         scopeType: null,
         scopeId: "42",
         targetId: "t-1",
         fields: static (ref AuditExtraFieldsWriter w) => w.Add("plan", "untyped-plan"));

      var typed = await recorder.RecordRawAsync(
         "item.updated",
         scopeType: "tenant",
         scopeId: "42",
         targetId: "t-1",
         fields: static (ref AuditExtraFieldsWriter w) => w.Add("plan", "tenant-plan"));

      var untypedRecord = new AuditRecord
      {
         Id = untyped.Id,
         OccurredAtUtc = untyped.OccurredAtUtc,
         EventCode = untyped.EventCode,
         EventVersion = untyped.EventVersion,
         Category = untyped.Category,
         Severity = untyped.Severity,
         ScopeType = null,
         ScopeId = "42",
         TargetId = "t-1",
         PayloadUtf8 = untyped.PayloadUtf8
      };

      store.Clear();
      await store.WriteBatchAsync([untypedRecord, typed]);

      var untypedScope = new AuditScopeKey(null, "42");
      var scopedReader = store.ForScope(untypedScope);

      await Assert.That(await scopedReader.CountAsync(new AuditQuery())).IsEqualTo(1);

      var page = await scopedReader.QueryPageAsync(new AuditQuery { Limit = 10 });
      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(page.Items[0].ScopeType).IsNull();

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(store, untypedScope, "t-1", clock.GetUtcNow().AddMinutes(1));
      await Assert.That(snapshot.Fields["plan"].RawJson).IsEqualTo("\"untyped-plan\"");

      using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
      var received = new List<AuditRecord>();
      var readTask = Task.Run(async () =>
      {
         await foreach (var item in stream.SubscribeAsync(scopeFilter: untypedScope, ct: cts.Token))
         {
            received.Add(item);

            if (received.Count == 1)
            {
               break;
            }
         }
      }, cts.Token);

      while (stream.SubscriberCount == 0)
      {
         await Task.Yield();
      }

      stream.Publish(typed);
      stream.Publish(untypedRecord);
      await readTask;

      await Assert.That(received.Count).IsEqualTo(1);
      await Assert.That(received[0].ScopeType).IsNull();
      stream.Dispose();
   }

   [Test]
   public async Task AuditOperationScopeRestoresActivityCurrentAndDoesNotInflateParentChildCount()
   {
      var store = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         store,
         new AuditRecorderOptions { EnableTracing = true });

      using var listener = new ActivityListener
      {
         ShouldListenTo = static s => s.Name == AuditActivitySource.Name,
         Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded
      };

      ActivitySource.AddActivityListener(listener);

      var beforeActivity = Activity.Current;

      await using (var outer = recorder.BeginOperation("outer.op", "guild", "g-1", actorId: "outer-actor"))
      {
         await recorder.RecordRawAsync("outer.child", "guild", "g-1");

         await using (var inner = recorder.BeginOperation("inner.op", "guild", "g-1", actorId: null))
         {
            await recorder.RecordRawAsync("inner.child", "guild", "g-1");
            await inner.CompleteAsync();
            await Assert.That(inner.ChildEventCount).IsEqualTo(1);
            await Assert.That(inner.SummaryRecord!.ActorId).IsNull();
         }

         await outer.CompleteAsync();
         await Assert.That(outer.ChildEventCount).IsEqualTo(1);
      }

      await Assert.That(Activity.Current).IsEqualTo(beforeActivity);
   }

   [Test]
   public async Task AuditTimeTravelSanitizesJsonEscapedPersonalDataInsideContainersAndPreservesNonDiffChangesObject()
   {
      var clock = new DeterministicTimeProvider();
      var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var encrypted = protector.Protect("u-1", "email", "alice@example.com")!;
      var escapedEncrypted = encrypted.Replace(":", "\\u003a", StringComparison.Ordinal);

      var store = new InMemoryAuditSink();
      var scope = new AuditScopeKey("tenant", "t-1");

      await store.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "profile.snapshot",
         EventVersion = 1,
         Category = "profile",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-1",
         TargetId = "u-1",
         PayloadJson = $"{{\"contact\":{{\"email\":\"{escapedEncrypted}\"}},\"changes\":{{\"note\":\"meta\"}},\"status\":\"active\"}}"
      });

      var masked = await AuditTimeTravel.ReconstructStateAtAsync(store, scope, "u-1", clock.GetUtcNow().AddMinutes(1), protector: null);
      var revealed = await AuditTimeTravel.ReconstructStateAtAsync(store, scope, "u-1", clock.GetUtcNow().AddMinutes(1), protector: protector);

      await Assert.That(masked.Fields["status"].RawJson).IsEqualTo("\"active\"");
      await Assert.That(masked.Fields["contact"].RawJson).Contains("[PERSONAL_DATA]");
      await Assert.That(masked.Fields["contact"].RawJson).DoesNotContain("enc");
      await Assert.That(revealed.Fields["contact"].RawJson).Contains("alice@example.com");
   }

   [Test]
   public async Task AuditThresholdRuleHandlesBoundaryTimestampsWithoutOverflow()
   {
      var rule = new AuditThresholdRule(
         "r-edge",
         "Edge Rule",
         static _ => true,
         threshold: 1,
         window: TimeSpan.FromMinutes(5),
         groupBy: AuditRuleGroupBy.Scope,
         cooldown: TimeSpan.FromMinutes(10));

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.MinValue,
         EventCode = "edge.ev",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ScopeType = "tenant",
         ScopeId = "t-1"
      };

      var minAlert = rule.Evaluate(record, DateTimeOffset.MinValue);
      await Assert.That(minAlert).IsNotNull();

      var maxRule = new AuditThresholdRule(
         "r-edge-max",
         "Edge Max Rule",
         static _ => true,
         threshold: 1,
         window: TimeSpan.FromMinutes(5),
         groupBy: AuditRuleGroupBy.Scope,
         cooldown: TimeSpan.FromMinutes(10));

      var maxAlert = maxRule.Evaluate(record, DateTimeOffset.MaxValue);
      await Assert.That(maxAlert).IsNotNull();
   }
}
