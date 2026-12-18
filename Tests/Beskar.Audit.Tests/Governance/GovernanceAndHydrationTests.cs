using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Governance;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Governance;

public sealed class GovernanceAndHydrationTests
{
   [Test]
   public async Task ScopedAndAuditingReadersEnforceIsolationAndRecordMetaReadsWithoutRecursion()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         },
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore());

      await recorder.RecordRawAsync("guild.kick", "guild", "g-1", "u-1", "u-2", message: "kicked");
      await recorder.RecordRawAsync("guild.kick", "guild", "g-2", "u-9", "u-8", message: "other");

      var scoped = sink.ForScope("guild", "g-1");

      var crossTenantAttempt = await scoped.QueryPageAsync(new AuditQuery
      {
         ScopeType = "guild",
         ScopeId = "g-2"
      });

      await Assert.That(crossTenantAttempt.Items.Count).IsEqualTo(1);
      await Assert.That(crossTenantAttempt.Items[0].ScopeId).IsEqualTo("g-1");

      var streamedCount = 0;

      await foreach (var rec in scoped.QueryAsync(new AuditQuery { ScopeType = "guild", ScopeId = "g-2" }))
      {
         await Assert.That(rec.ScopeId).IsEqualTo("g-1");
         streamedCount++;
      }

      await Assert.That(streamedCount).IsEqualTo(1);
      await Assert.That(await scoped.CountAsync(new AuditQuery { ScopeType = "guild", ScopeId = "g-2" })).IsEqualTo(1);

      var verify = await scoped.VerifyChainAsync(new AuditScopeKey("guild", "g-2"));
      await Assert.That(verify.IsValid).IsTrue();
      await Assert.That(verify.VerifiedCount).IsEqualTo(1);

      await Assert.That(() => new ScopedAuditReader(sink, AuditScopeKey.Global)).Throws<ArgumentException>();

      var auditedReader = scoped.WithReadAuditing(recorder, static () => "auditor-1");
      var page = await auditedReader.QueryPageAsync(new AuditQuery { ActorId = "u-1", Limit = 25 });

      await Assert.That(page.Items.Count).IsEqualTo(1);

      var iterated = 0;

      await foreach (var _ in auditedReader.QueryAsync(new AuditQuery { TargetId = "u-2" }))
      {
         iterated++;
      }

      await Assert.That(iterated).IsEqualTo(1);
      await Assert.That(await auditedReader.CountAsync(new AuditQuery())).IsEqualTo(1);
      await Assert.That((await auditedReader.VerifyChainAsync(AuditScopeKey.Global)).IsValid).IsTrue();

      var metaReads = await sink.QueryPageAsync(new AuditQuery
      {
         ScopeType = "audit_access",
         EventCodes = ["audit.log.queried"]
      });

      await Assert.That(metaReads.Items.Count).IsEqualTo(2);
      await Assert.That(metaReads.Items[0].ActorId).IsEqualTo("auditor-1");
      await Assert.That(metaReads.Items[0].Severity).IsEqualTo(AuditSeverity.Notice);
   }

   [Test]
   public async Task BatchHydratorResolvesAllExtractorsConcurrentlyWithFallbacksAndBoundarySafeMessages()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { TimeProvider = clock });

      await recorder.RecordRawAsync(
         "role.assign",
         "guild",
         "g-7",
         actorId: "u-1",
         targetId: "u-10",
         fields: static (ref AuditExtraFieldsWriter w) =>
         {
            w.Add("roleId", "r-admin");
            w.Add("ticketNum", 99);
         },
         message: "u-1 assigned role to u-10 (not u-100 or myu-1)",
         category: "roles");

      clock.Advance(TimeSpan.FromSeconds(1));

      var directRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "channel.move",
         EventVersion = 1,
         Category = "channels",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "g-7",
         ActorId = "u-1",
         TargetId = "u-missing",
         SubjectId = "sub-42",
         Message = "u-1 moved u-missing",
         PayloadJson = """{"channelId":"ch-5","nested":{"ignored":"x"},"numericId":77}""",
         ExtraJson = """{"roleId":"r-mod"}"""
      };

      await sink.WriteAsync(directRecord);

      var userResolver = new DelegateEntityResolver("user", ids =>
      {
         var map = new Dictionary<string, AuditResolvedEntity>(StringComparer.Ordinal);

         foreach (var id in ids)
         {
            if (id == "u-1")
            {
               map[id] = new AuditResolvedEntity
               {
                  EntityType = "user",
                  Id = id,
                  DisplayName = "Alice",
                  Raw = new SampleHydratedUser("@alice", 9)
               };
            }
            else if (id == "u-10")
            {
               map[id] = new AuditResolvedEntity
               {
                  EntityType = "user",
                  Id = id,
                  DisplayName = "Bob"
               };
            }
         }

         return map;
      });

      var roleResolver = new DelegateEntityResolver("role", ids =>
         ids.ToDictionary(
            id => id,
            id => new AuditResolvedEntity { EntityType = "role", Id = id, DisplayName = "Role:" + id },
            StringComparer.Ordinal));

      var channelResolver = new DelegateEntityResolver("channel", ids =>
         ids.ToDictionary(
            id => id,
            id => new AuditResolvedEntity { EntityType = "channel", Id = id, DisplayName = "#" + id },
            StringComparer.Ordinal));

      var failingResolver = new DelegateEntityResolver("broken", _ => throw new InvalidOperationException("down"));
      var capturedErrors = new List<string>();

      var hydrator = new AuditBatchHydrator(
         resolvers: [userResolver, roleResolver, channelResolver, failingResolver],
         extractors:
         [
            AuditEntityIdExtractors.Actor("user"),
            AuditEntityIdExtractors.Target("user"),
            AuditEntityIdExtractors.Subject("subject"),
            AuditEntityIdExtractors.Scope("guild", onlyForScopeType: "guild"),
            AuditEntityIdExtractors.ExtraField("role", "roleId"),
            AuditEntityIdExtractors.PayloadField("channel", "channelId", onlyForEventCode: "channel.move"),
            AuditEntityIdExtractors.PayloadField("channel", "numericId", onlyForEventCode: "channel.move"),
            AuditEntityIdExtractors.Custom("broken", static (_, set) => set.Add("b-1"))
         ],
         deletedFallbackFactory: static (entityType, id) => new AuditResolvedEntity
         {
            EntityType = entityType,
            Id = id,
            DisplayName = "[Deleted]",
            IsDeleted = true
         },
         onResolverError: (ex, type) => capturedErrors.Add($"{type}:{ex.Message}"));

      await Assert.That(hydrator.RegisteredEntityTypes.Count).IsEqualTo(4);

      var hydratedReader = sink.WithHydration(hydrator);
      var hydrated = await hydratedReader.QueryHydratedPageAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending
      });

      await Assert.That(userResolver.CallCount).IsEqualTo(1);
      await Assert.That(roleResolver.CallCount).IsEqualTo(1);
      await Assert.That(channelResolver.CallCount).IsEqualTo(1);
      await Assert.That(capturedErrors.Count).IsEqualTo(1);
      await Assert.That(capturedErrors[0]).Contains("broken:down");

      var first = hydrated.Items[0];
      var second = hydrated.Items[1];

      await Assert.That(hydrated.TryGetActor(first, out var actor)).IsTrue();
      await Assert.That(actor!.DisplayName).IsEqualTo("Alice");
      await Assert.That(hydrated.TryGetTarget(first, out var target)).IsTrue();
      await Assert.That(target!.DisplayName).IsEqualTo("Bob");
      await Assert.That(hydrated.TryGetRaw<SampleHydratedUser>("user", "u-1", out var rawUser)).IsTrue();
      await Assert.That(rawUser!.Handle).IsEqualTo("@alice");
      await Assert.That(hydrated.TryGetRaw<SampleHydratedUser>("user", "u-10", out _)).IsFalse();
      await Assert.That(hydrated.GetDisplayName("user", "u-missing")).IsEqualTo("[Deleted]");
      await Assert.That(hydrated.GetDisplayName("user", "u-never", fallback: "Unknown")).IsEqualTo("Unknown");
      await Assert.That(hydrated.TryResolve("role", "r-mod", out _)).IsTrue();
      await Assert.That(hydrated.TryResolve("channel", "ch-5", out _)).IsTrue();
      await Assert.That(hydrated.TryResolve("channel", "77", out _)).IsTrue();

      var formatted = hydrated.FormatMessageWithDisplayNames(first);
      await Assert.That(formatted).IsEqualTo("Alice assigned role to Bob (not u-100 or myu-1)");

      var formattedDeleted = hydrated.FormatMessageWithDisplayNames(second, static _ => null);
      await Assert.That(formattedDeleted).IsEqualTo("Alice moved [Deleted]");

      var filtered = await sink.QueryHydratedPageAsync(
         new AuditQuery(),
         hydrator,
         includeEntityTypes: ["role"]);

      await Assert.That(filtered.TryResolve("role", "r-mod", out _)).IsTrue();
      await Assert.That(filtered.TryResolve("user", "u-1", out _)).IsFalse();

      var wildcard = await hydratedReader.HydratePageAsync(new AuditPage([], null, false));
      await Assert.That(wildcard.Items.Count).IsEqualTo(0);
   }

   [Test]
   public async Task CachingEntityResolverTracksHitsMissesNegativeTtlExpiryInvalidationAndCapacity()
   {
      var clock = new DeterministicTimeProvider();
      var inner = new DelegateEntityResolver("user", ids =>
      {
         var map = new Dictionary<string, AuditResolvedEntity>(StringComparer.Ordinal);

         foreach (var id in ids)
         {
            if (!id.StartsWith("missing", StringComparison.Ordinal))
            {
               map[id] = new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "Name:" + id };
            }
         }

         return map;
      });

      var cached = new CachingAuditBatchEntityResolver(
         inner,
         ttl: TimeSpan.FromMinutes(2),
         negativeTtl: TimeSpan.FromSeconds(30),
         maxEntries: 16,
         timeProvider: clock);

      await Assert.That(cached.EntityType).IsEqualTo("user");
      await Assert.That((await cached.ResolveBatchAsync([])).Count).IsEqualTo(0);

      var first = await cached.ResolveBatchAsync(["u-1", "missing-1"]);
      await Assert.That(first.ContainsKey("u-1")).IsTrue();
      await Assert.That(first.ContainsKey("missing-1")).IsFalse();
      await Assert.That(cached.CacheMisses).IsEqualTo(2);
      await Assert.That(cached.CacheHits).IsEqualTo(0);

      var second = await cached.ResolveBatchAsync(["u-1", "missing-1"]);
      await Assert.That(second.ContainsKey("u-1")).IsTrue();
      await Assert.That(inner.CallCount).IsEqualTo(1);
      await Assert.That(cached.CacheHits).IsEqualTo(2);

      clock.Advance(TimeSpan.FromSeconds(35));
      await cached.ResolveBatchAsync(["u-1", "missing-1"]);
      await Assert.That(inner.CallCount).IsEqualTo(2);
      await Assert.That(inner.RequestedBatches[1].SequenceEqual(["missing-1"])).IsTrue();

      await Assert.That(cached.Invalidate("u-1")).IsTrue();
      await Assert.That(cached.Invalidate("u-1")).IsFalse();
      await cached.ResolveBatchAsync(["u-1"]);
      await Assert.That(inner.CallCount).IsEqualTo(3);

      var bulkIds = Enumerable.Range(1, 20).Select(i => "u-bulk-" + i.ToString(CultureInfo.InvariantCulture)).ToArray();
      await cached.ResolveBatchAsync(bulkIds);

      cached.Clear();
      await cached.ResolveBatchAsync(["u-1"]);
      await Assert.That(inner.CallCount).IsEqualTo(5);
   }
}
