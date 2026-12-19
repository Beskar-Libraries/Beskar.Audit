using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Governance;
using Beskar.Audit.Hydration;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Governance;

public sealed class GovernanceAndHydrationEdgeTests
{
   private static AuditRecord CreateRecord(
      DateTimeOffset ts,
      AuditRecordId? id = null,
      string? scopeType = "tenant",
      string? scopeId = "t-1",
      string eventCode = "gov.ev",
      string? actorId = "u-1",
      string? targetId = "u-2",
      string? subjectId = "s-1",
      string? message = null,
      string payloadJson = "{}")
      => new()
      {
         Id = id ?? AuditRecordId.NewId(ts),
         OccurredAtUtc = ts,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "gov",
         Severity = AuditSeverity.Info,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         SubjectId = subjectId,
         Message = message,
         PayloadJson = payloadJson
      };

   [Test]
   public async Task AuditingAuditReaderSuppressesTrueReentrantRecursionDuringReadAudit()
   {
      var sink = new InMemoryAuditSink();
      var now = new DateTimeOffset(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);
      await sink.WriteAsync(CreateRecord(now));

      AuditingAuditReader? reader = null;
      var recorder = new CallbackAuditRecorder(async (code, ct) =>
      {
         var nestedCount = await reader!.CountAsync(new AuditQuery(), ct).ConfigureAwait(false);
         await Assert.That(nestedCount).IsEqualTo(1);
         return CreateRecord(now, eventCode: code);
      });

      reader = new AuditingAuditReader(sink, recorder, static () => "auditor-reentrant");

      var page = await reader.QueryPageAsync(new AuditQuery());

      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(recorder.RawCalls).IsEqualTo(1);
   }

   [Test]
   public async Task AuditingAuditReaderResetsSuppressionFlagInFinallyWhenRecorderThrows()
   {
      var sink = new InMemoryAuditSink();
      var now = new DateTimeOffset(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);
      await sink.WriteAsync(CreateRecord(now));

      var shouldThrow = true;
      var recorder = new CallbackAuditRecorder((code, _) =>
      {
         if (shouldThrow)
         {
            throw new IOException("meta-audit recorder failed");
         }

         return ValueTask.FromResult(CreateRecord(now, eventCode: code));
      });

      var reader = new AuditingAuditReader(sink, recorder);

      await Assert.That(async () => await reader.CountAsync(new AuditQuery())).Throws<IOException>();

      shouldThrow = false;
      var count = await reader.CountAsync(new AuditQuery());

      await Assert.That(count).IsEqualTo(1);
      await Assert.That(recorder.RawCalls).IsEqualTo(2);
   }

   [Test]
   public async Task AuditingAuditReaderDelegatesVerifyChainAndValidatesArguments()
   {
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new CallbackAuditRecorder((code, _) => ValueTask.FromResult(CreateRecord(DateTimeOffset.UtcNow, eventCode: code)));
      var reader = new AuditingAuditReader(sink, recorder);

      var verifyResult = await reader.VerifyChainAsync(new AuditScopeKey("tenant", "t-1"));

      await Assert.That(verifyResult.IsValid).IsTrue();
      await Assert.That(recorder.RawCalls).IsEqualTo(0);

      await Assert.That(() => new AuditingAuditReader(null!, recorder)).Throws<ArgumentNullException>();
      await Assert.That(() => new AuditingAuditReader(sink, null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.QueryPageAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await reader.CountAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditReaderPagingBreaksSameTickTiesDeterministicallyAcrossPages()
   {
      var sameTimestamp = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var sink = new InMemoryAuditSink();

      AuditRecordId[] orderedIds =
      [
         new(new Guid("00000000-0000-0000-0000-000000000001")),
         new(new Guid("00000000-0000-0000-0000-000000000002")),
         new(new Guid("00000000-0000-0000-0000-000000000003")),
         new(new Guid("00000000-0000-0000-0000-000000000004")),
         new(new Guid("00000000-0000-0000-0000-000000000005"))
      ];

      foreach (var id in orderedIds.Reverse())
      {
         await sink.WriteAsync(CreateRecord(sameTimestamp, id: id));
      }

      var collected = new List<AuditRecordId>();
      AuditCursor? cursor = null;

      while (true)
      {
         var page = await AuditReaderPaging.QueryPageCoreAsync(
            sink,
            new AuditQuery
            {
               SortDirection = AuditSortDirection.Ascending,
               Limit = 2,
               Cursor = cursor
            });

         collected.AddRange(page.Items.Select(static r => r.Id));

         if (!page.HasMore)
         {
            await Assert.That(page.NextCursor).IsNull();
            break;
         }

         cursor = page.NextCursor;
      }

      await Assert.That(collected.SequenceEqual(orderedIds)).IsTrue();
   }

   [Test]
   public async Task AuditReaderPagingHandlesExactPageMultipleAndOffsetIgnoredWhenCursorPresent()
   {
      var baseTime = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var sink = new InMemoryAuditSink();

      for (var i = 0; i < 4; i++)
      {
         await sink.WriteAsync(CreateRecord(baseTime.AddSeconds(i), eventCode: $"ev.{i}"));
      }

      var exactPage1 = await AuditReaderPaging.QueryPageCoreAsync(
         sink,
         new AuditQuery { SortDirection = AuditSortDirection.Ascending, Limit = 2 });

      var exactPage2 = await AuditReaderPaging.QueryPageCoreAsync(
         sink,
         new AuditQuery { SortDirection = AuditSortDirection.Ascending, Limit = 2, Cursor = exactPage1.NextCursor, Offset = 99 });

      await Assert.That(exactPage1.HasMore).IsTrue();
      await Assert.That(exactPage2.Items.Count).IsEqualTo(2);
      await Assert.That(exactPage2.HasMore).IsFalse();
      await Assert.That(exactPage2.NextCursor).IsNull();
      await Assert.That(exactPage2.Items[0].EventCode).IsEqualTo("ev.2");
      await Assert.That(exactPage2.Items[1].EventCode).IsEqualTo("ev.3");

      var offsetPage = await AuditReaderPaging.QueryPageCoreAsync(
         sink,
         new AuditQuery { SortDirection = AuditSortDirection.Ascending, Offset = 2, Limit = 2 });

      await Assert.That(offsetPage.Items.Count).IsEqualTo(2);
      await Assert.That(offsetPage.Items[0].EventCode).IsEqualTo("ev.2");
   }

   [Test]
   public async Task ScopedAuditReaderSupportsUntypedScopeAndRejectsGlobalScope()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(CreateRecord(now, scopeType: null, scopeId: "untyped-1", eventCode: "u.1"));
      await sink.WriteAsync(CreateRecord(now.AddSeconds(1), scopeType: "tenant", scopeId: "t-other", eventCode: "t.1"));

      var untypedReader = new ScopedAuditReader(sink, null, "untyped-1");
      var page = await untypedReader.QueryPageAsync(new AuditQuery { ScopeType = "tenant", ScopeId = "t-other" });

      await Assert.That(untypedReader.Scope.ScopeType).IsNull();
      await Assert.That(untypedReader.Scope.ScopeId).IsEqualTo("untyped-1");
      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(page.Items[0].EventCode).IsEqualTo("u.1");

      await Assert.That(() => new ScopedAuditReader(null!, "tenant", "t-1")).Throws<ArgumentNullException>();
      await Assert.That(() => new ScopedAuditReader(sink, AuditScopeKey.Global)).Throws<ArgumentException>();
      await Assert.That(() => untypedReader.QueryAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await untypedReader.QueryPageAsync(null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await untypedReader.CountAsync(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditEntityIdExtractorsExtractSubjectScopeActorTargetAndPayloadFields()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var record = CreateRecord(
         now,
         scopeType: "org",
         scopeId: "org-42",
         eventCode: "order.created",
         actorId: "actor-1",
         targetId: "target-2",
         subjectId: "subject-3",
         payloadJson: "{\"nested\":{\"orderId\":\"wrong\"},\"orderId\":98765,\"flag\":true,\"empty\":\"\"}");

      var subjectIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.Subject("person").CollectIds(record, subjectIds);

      var scopeAllIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.Scope("organization").CollectIds(record, scopeAllIds);

      var scopeMismatchIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.Scope("organization", onlyForScopeType: "guild").CollectIds(record, scopeMismatchIds);

      var actorTargetIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.ActorAndTarget("user").CollectIds(record, actorTargetIds);

      var payloadAnyEventIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.PayloadField("order", "orderId", onlyForEventCode: null).CollectIds(record, payloadAnyEventIds);

      var payloadBoolIds = new HashSet<string>(StringComparer.Ordinal);
      AuditEntityIdExtractors.PayloadField("order", "flag").CollectIds(record, payloadBoolIds);

      await Assert.That(subjectIds.SetEquals(["subject-3"])).IsTrue();
      await Assert.That(scopeAllIds.SetEquals(["org-42"])).IsTrue();
      await Assert.That(scopeMismatchIds.Count).IsEqualTo(0);
      await Assert.That(actorTargetIds.SetEquals(["actor-1", "target-2"])).IsTrue();
      await Assert.That(payloadAnyEventIds.SetEquals(["98765"])).IsTrue();
      await Assert.That(payloadBoolIds.Count).IsEqualTo(0);
   }

   [Test]
   public async Task AuditBatchHydratorAutoRegistersUserExtractorSupportsWildcardsAndPropagatesCancellation()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var record = CreateRecord(now, actorId: "u-1", targetId: "u-2");

      var userResolver = new DelegateEntityResolver("user", static ids =>
         ids.ToDictionary(id => id, id => new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "U:" + id }, StringComparer.Ordinal));

      var hydrator = new AuditBatchHydrator([userResolver]);

      var defaultHydrated = await hydrator.HydrateAsync([record]);
      var starWildcard = await hydrator.HydrateAsync([record], includeEntityTypes: ["*"]);
      var allWildcard = await hydrator.HydrateAsync([record], includeEntityTypes: ["ALL"]);

      await Assert.That(defaultHydrated.TryResolve("user", "u-1", out _)).IsTrue();
      await Assert.That(defaultHydrated.TryResolve("user", "u-2", out _)).IsTrue();
      await Assert.That(starWildcard.TryResolve("user", "u-1", out _)).IsTrue();
      await Assert.That(allWildcard.TryResolve("user", "u-2", out _)).IsTrue();

      var errorHandlerCalls = 0;
      var cancellingResolver = new DelegateAuditBatchEntityResolver(
         "user",
         static (_, ct) =>
         {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(new Dictionary<string, AuditResolvedEntity>());
         });

      var cancellingHydrator = new AuditBatchHydrator(
         [cancellingResolver],
         onResolverError: (_, _) => errorHandlerCalls++);

      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await cancellingHydrator.HydrateAsync([record], ct: cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(errorHandlerCalls).IsEqualTo(0);
   }

   [Test]
   public async Task AuditBatchHydratorSkipsMalformedJsonPayloadsWhenExtractingPayloadFields()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      var malformedRecord = CreateRecord(
         now,
         actorId: null,
         targetId: null,
         payloadJson: "{not-valid-json");
      var validRecord = CreateRecord(
         now.AddSeconds(1),
         actorId: null,
         targetId: null,
         payloadJson: "{\"targetUserId\":\"u-1\"}");

      var userResolver = new DelegateEntityResolver("user", static ids =>
         ids.ToDictionary(
            id => id,
            id => new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "U:" + id },
            StringComparer.Ordinal));

      var hydrator = new AuditBatchHydrator(
         resolvers: [userResolver],
         extractors: [AuditEntityIdExtractors.PayloadField("user", "targetUserId")]);

      var page = new AuditPage([malformedRecord, validRecord], null, false);
      var hydrated = await hydrator.HydrateAsync(page);

      await Assert.That(hydrated.Items.Count).IsEqualTo(2);
      await Assert.That(hydrated.TryResolve("user", "u-1", out var resolved)).IsTrue();
      await Assert.That(resolved!.DisplayName).IsEqualTo("U:u-1");
   }

   [Test]
   public async Task CachingEntityResolverExpiresPositiveTtlEvictsAtCapacityAndDeduplicatesIds()
   {
      var clock = new DeterministicTimeProvider();
      var innerCalls = new List<IReadOnlyList<string>>();

      var inner = new DelegateAuditBatchEntityResolver(
         "user",
         (ids, _) =>
         {
            innerCalls.Add([.. ids]);
            var map = ids.ToDictionary(
               id => id,
               id => new AuditResolvedEntity { EntityType = "user", Id = id, DisplayName = "N:" + id },
               StringComparer.Ordinal);
            return ValueTask.FromResult<IReadOnlyDictionary<string, AuditResolvedEntity>>(map);
         });

      var cache = new CachingAuditBatchEntityResolver(inner, ttl: TimeSpan.FromSeconds(10), negativeTtl: TimeSpan.FromSeconds(5), maxEntries: 16, timeProvider: clock);

      var deduped = await cache.ResolveBatchAsync(["u-1", "u-1", "u-1"]);

      await Assert.That(deduped.Count).IsEqualTo(1);
      await Assert.That(innerCalls.Count).IsEqualTo(1);
      await Assert.That(innerCalls[0].Count).IsEqualTo(1);
      await Assert.That(cache.CacheMisses).IsEqualTo(1);

      clock.Advance(TimeSpan.FromSeconds(11));
      await cache.ResolveBatchAsync(["u-1"]);
      await Assert.That(innerCalls.Count).IsEqualTo(2);

      var fillBatch = Enumerable.Range(0, 16)
         .Select(i => string.Create(CultureInfo.InvariantCulture, $"cap-{i}"))
         .ToArray();
      await cache.ResolveBatchAsync(fillBatch);

      await cache.ResolveBatchAsync(["cap-overflow"]);
      var missesBefore = cache.CacheMisses;

      await cache.ResolveBatchAsync(["cap-0"]);
      await Assert.That(cache.CacheMisses).IsEqualTo(missesBefore + 1);
   }

   [Test]
   public async Task AuditHydrationExtensionsHandlesSelfActionPrefixCollisionAndLongMessages()
   {
      var now = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

      var resolved = new Dictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>>
      {
         ["user"] = new Dictionary<string, AuditResolvedEntity>
         {
            ["u-1"] = new AuditResolvedEntity { EntityType = "user", Id = "u-1", DisplayName = "Alice", Raw = 42 },
            ["u-10"] = new AuditResolvedEntity { EntityType = "user", Id = "u-10", DisplayName = "Bob" }
         }
      };

      var page = new AuditHydratedPage([], null, false, resolved);

      var selfRecord = CreateRecord(now, actorId: "u-1", targetId: "u-1", message: "u-1 updated u-1 profile");
      var prefixRecord = CreateRecord(now, actorId: "u-1", targetId: "u-10", message: "u-1 promoted u-10");
      var padding = new string('x', 300);
      var longRecord = CreateRecord(now, actorId: "u-1", targetId: "u-10", message: $"{padding} u-1 -> u-10 {padding}");

      await Assert.That(page.FormatMessageWithDisplayNames(selfRecord)).IsEqualTo("Alice updated Alice profile");
      await Assert.That(page.FormatMessageWithDisplayNames(prefixRecord)).IsEqualTo("Alice promoted Bob");
      await Assert.That(page.FormatMessageWithDisplayNames(longRecord)).IsEqualTo($"{padding} Alice -> Bob {padding}");

      await Assert.That(page.TryGetRaw<int>("user", "u-1", out var rawVal)).IsTrue();
      await Assert.That(rawVal).IsEqualTo(42);
      await Assert.That(page.TryGetRaw<int>("user", "missing", out _)).IsFalse();
      await Assert.That(page.GetDisplayName("user", "u-1")).IsEqualTo("Alice");
      await Assert.That(page.GetDisplayName("user", "missing", "Fallback")).IsEqualTo("Fallback");
      await Assert.That(page.GetDisplayName("user", "missing")).IsEqualTo("missing");
   }
}
