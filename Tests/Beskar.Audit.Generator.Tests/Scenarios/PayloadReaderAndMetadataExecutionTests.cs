using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class PayloadReaderAndMetadataExecutionTests
{
   [Test]
   public async Task TryReadPayloadJsonRejectsNonObjectRoots()
   {
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("[]"u8, out _)).IsFalse();
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("123"u8, out _)).IsFalse();
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("\"hello\""u8, out _)).IsFalse();
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("true"u8, out _)).IsFalse();
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("null"u8, out _)).IsFalse();
   }

   [Test]
   public async Task TryReadPayloadJsonSkipsUnknownNestedObjectsAndArraysCleanly()
   {
      var json = """{"unknownObj":{"a":1,"b":[1,2,{"c":true}]},"unknownArr":[1,"x",{"nested":[]}],"label":"kept","sequence":77}"""u8;

      await Assert.That(MutableRecordStructEvent.TryReadPayloadJson(json, out var restored)).IsTrue();
      await Assert.That(restored.Label).IsEqualTo("kept");
      await Assert.That(restored.Sequence).IsEqualTo(77);
   }

   [Test]
   public async Task TryReadPayloadJsonHandlesMismatchedTokenTypesWithoutThrowing()
   {
      var json =
         """
         {
            "tenantId": {"unexpected": 1},
            "label": 12345,
            "eventDate": "not-a-date",
            "eventTime": [1, 2],
            "elapsed": "invalid-span",
            "nestedSeverity": "NotAnEnumValue",
            "tag": 999,
            "optionalCount": "not-an-int",
            "items": {"wrong": "object"},
            "numbers": ["bad", 42],
            "flags": 123,
            "counters": [1, 2, 3],
            "detail": [1, 2]
         }
         """u8;

      await Assert.That(ComplexPayloadEvent.TryReadPayloadJson(json, out var restored)).IsTrue();
      await Assert.That(restored.TenantId).IsNull();
      await Assert.That(restored.Label).IsNull();
      await Assert.That(restored.OptionalCount).IsNull();
      await Assert.That(restored.Items).IsNull();
      await Assert.That(restored.Numbers).IsEquivalentTo([0, 42]);
      await Assert.That(restored.Counters).IsNull();
      await Assert.That(restored.Detail).IsNull();
   }

   [Test]
   public async Task TryReadPayloadJsonAcceptsBothAuditPropertyNameAliasAndClrName()
   {
      var aliasOk = RenamedPersonalDataEvent.TryReadPayloadJson("""{"userId":"u-1","member_email":"alias@example.com"}"""u8, out var fromAlias);
      var clrOk = RenamedPersonalDataEvent.TryReadPayloadJson("""{"userId":"u-2","MemberEmail":"clr@example.com"}"""u8, out var fromClr);

      await Assert.That(aliasOk).IsTrue();
      await Assert.That(fromAlias.UserId).IsEqualTo("u-1");
      await Assert.That(fromAlias.MemberEmail).IsEqualTo("alias@example.com");

      await Assert.That(clrOk).IsTrue();
      await Assert.That(fromClr.UserId).IsEqualTo("u-2");
      await Assert.That(fromClr.MemberEmail).IsEqualTo("clr@example.com");
   }

   [Test]
   public async Task TryReadPayloadJsonSkipsNonStringRedactedAndHashedPropertiesIncludingNestedContainers()
   {
      var json =
         """
         {
            "fullMasked":"[HIDDEN]",
            "redactedNumber":{"nested":"skip"},
            "hashedNumber":[1,2,3],
            "hashedValue":"h-val"
         }
         """u8;

      await Assert.That(AllRedactionModesEvent.TryReadPayloadJson(json, out var restored)).IsTrue();
      await Assert.That(restored.FullMasked).IsEqualTo("[HIDDEN]");
      await Assert.That(restored.RedactedNumber).IsEqualTo(0);
      await Assert.That(restored.HashedNumber).IsEqualTo(0L);
      await Assert.That(restored.HashedValue).IsEqualTo("h-val");
   }

   [Test]
   public async Task TryReadPayloadJsonWithNullProtectorAndNullTokensForPersonalData()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var ev = new RenamedPersonalDataEvent("u-raw", "secret@example.com");
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(RenamedPersonalDataEvent.TryReadPayloadJson(record.PayloadUtf8.Span, out var withoutProtector, protector: null)).IsTrue();
      await Assert.That(withoutProtector.MemberEmail).StartsWith("enc:v1:u-raw:");

      var nullPiiJson = """{"userId":"u-null","member_email":null}"""u8;

      await Assert.That(RenamedPersonalDataEvent.TryReadPayloadJson(nullPiiJson, out var withNullToken, protector: protector)).IsTrue();
      await Assert.That(withNullToken.UserId).IsEqualTo("u-null");
      await Assert.That(withNullToken.MemberEmail).IsNull();

      var objectPiiJson = """{"userId":"u-obj","member_email":{"unexpected":true}}"""u8;

      await Assert.That(RenamedPersonalDataEvent.TryReadPayloadJson(objectPiiJson, out var withObjToken, protector: protector)).IsTrue();
      await Assert.That(withObjToken.UserId).IsEqualTo("u-obj");
      await Assert.That(withObjToken.MemberEmail).IsNull();
   }

   [Test]
   public async Task AllRedactionModesWorkOnPayloadAndAvoidDoubleRedactionOnPersistedRead()
   {
      var redactor = DefaultAuditRedactor.Instance;
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         redactor: redactor);

      var ev = new AllRedactionModesEvent(
         FullMasked: "alice-secret",
         EmailMasked: "alice@example.com",
         Last4Masked: "4111-2222-3333-9876",
         HashModeMasked: "hash-mode-input",
         RemovedValue: "must-not-appear",
         HashedValue: "hash-attr-input",
         RedactedNumber: 4242,
         HashedNumber: 9001L);

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).Contains("\"fullMasked\":\"[HIDDEN]\"");
      await Assert.That(record.PayloadJson).Contains("\"emailMasked\":\"a***@example.com\"");
      await Assert.That(record.PayloadJson).Contains("\"last4Masked\":\"***9876\"");
      await Assert.That(record.PayloadJson).DoesNotContain("must-not-appear");
      await Assert.That(record.PayloadJson).DoesNotContain("\"removedValue\"");
      await Assert.That(record.PayloadJson).DoesNotContain("hash-mode-input");
      await Assert.That(record.PayloadJson).DoesNotContain("hash-attr-input");
      await Assert.That(record.PayloadJson).DoesNotContain("4242");
      await Assert.That(record.PayloadJson).DoesNotContain("9001");

      var liveMessage = ev.FormatMessage("en", redactor, isPersistedRead: false);

      await Assert.That(record.TryReadPayload<AllRedactionModesEvent>(out var persisted)).IsTrue();

      var persistedMessage = persisted.FormatMessage("en", redactor, isPersistedRead: true);
      var doubleRedactedMessage = persisted.FormatMessage("en", redactor, isPersistedRead: false);

      await Assert.That(liveMessage).Contains("Full=[HIDDEN]");
      await Assert.That(liveMessage).Contains("Email=a***@example.com");
      await Assert.That(liveMessage).Contains("Last4=***9876");
      await Assert.That(persistedMessage).Contains("Email=a***@example.com");
      await Assert.That(persistedMessage).Contains("Last4=***9876");
      await Assert.That(persistedMessage).Contains($"HashAttr={persisted.HashedValue}");
      await Assert.That(doubleRedactedMessage).DoesNotContain($"HashAttr={persisted.HashedValue}");
   }

   [Test]
   public async Task ParameterlessAndRedactorExtractMetadataHonorRedactionAndHashFailClosedRules()
   {
      var ev = new AllRedactionModesEvent(
         FullMasked: "alice-secret",
         EmailMasked: "alice@example.com",
         Last4Masked: "9876",
         HashModeMasked: "hm",
         RemovedValue: "vault-1",
         HashedValue: "hv",
         RedactedNumber: 1,
         HashedNumber: 2L);

      var plainMeta = ev.ExtractMetadata();
      var redactedMeta = ev.ExtractMetadata(DefaultAuditRedactor.Instance);

      await Assert.That(plainMeta.ScopeType).IsEqualTo("vault");
      await Assert.That(plainMeta.ScopeId).IsNull();
      await Assert.That(plainMeta.ActorId).IsEqualTo("[HIDDEN]");
      await Assert.That(plainMeta.TargetId).IsNull();
      await Assert.That(plainMeta.SubjectId).IsNull();

      await Assert.That(redactedMeta.ScopeType).IsEqualTo("vault");
      await Assert.That(redactedMeta.ScopeId).IsNull();
      await Assert.That(redactedMeta.ActorId).IsEqualTo("[HIDDEN]");
      await Assert.That(redactedMeta.TargetId).IsEqualTo("a***@example.com");
      await Assert.That(redactedMeta.SubjectId).IsEqualTo("a***@example.com");

      var hashedRoleEvent = new ProtectedRoleMetadataEvent("bob@example.com");
      var plainHashedMeta = hashedRoleEvent.ExtractMetadata();
      var redactorHashedMeta = hashedRoleEvent.ExtractMetadata(DefaultAuditRedactor.Instance);

      await Assert.That(plainHashedMeta.ActorId).IsNull();
      await Assert.That(redactorHashedMeta.ActorId).IsEqualTo(DefaultAuditRedactor.Instance.Hash("bob@example.com"));

      var nullActorEvent = ev with { FullMasked = null! };

      await Assert.That(nullActorEvent.ExtractMetadata().ActorId).IsNull();
   }

   [Test]
   public async Task RoleMetadataPrecedenceForSubjectAndScopeTypeFollowsHierarchy()
   {
      var explicitSubject = new RolePrecedenceSubjectEvent("s-1", "a-1", "t-1", "sub-1");
      var metaSubject = explicitSubject.ExtractMetadata();

      await Assert.That(metaSubject.ScopeType).IsEqualTo("explicit_scope");
      await Assert.That(metaSubject.ScopeId).IsEqualTo("s-1");
      await Assert.That(metaSubject.ActorId).IsEqualTo("a-1");
      await Assert.That(metaSubject.TargetId).IsEqualTo("t-1");
      await Assert.That(metaSubject.SubjectId).IsEqualTo("sub-1");

      var targetFallback = new RolePrecedenceTargetEvent("s-2", "a-2", "t-2");
      var metaTarget = targetFallback.ExtractMetadata();

      await Assert.That(metaTarget.ScopeType).IsEqualTo("event_scope");
      await Assert.That(metaTarget.SubjectId).IsEqualTo("t-2");

      var actorFallback = new RolePrecedenceActorEvent("s-3", "a-3", "pii-target");
      var metaActor = actorFallback.ExtractMetadata();

      await Assert.That(metaActor.ScopeType).IsEqualTo("cat_scope");
      await Assert.That(metaActor.TargetId).IsNull();
      await Assert.That(metaActor.SubjectId).IsEqualTo("a-3");

      var noneEvent = new RolePrecedenceNoneEvent("plain");
      var metaNone = noneEvent.ExtractMetadata();

      await Assert.That(metaNone.ScopeType).IsNull();
      await Assert.That(metaNone.ScopeId).IsNull();
      await Assert.That(metaNone.ActorId).IsNull();
      await Assert.That(metaNone.TargetId).IsNull();
      await Assert.That(metaNone.SubjectId).IsNull();
   }

   [Test]
   public async Task NonStringRolePropertiesFormatInvariantlyInMetadata()
   {
      var orgId = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff", CultureInfo.InvariantCulture);
      var targetId = AuditRecordId.NewId();
      var subjectId = AuditOperationId.NewId();
      var ev = new NonStringRoleEvent(orgId, 4200, targetId, subjectId);

      var expectedOrgId = orgId.ToString("D", CultureInfo.InvariantCulture);
      var expectedTargetId = targetId.ToString(null, CultureInfo.InvariantCulture);
      var expectedSubjectId = subjectId.ToString(null, CultureInfo.InvariantCulture);

      var meta = ev.ExtractMetadata();

      await Assert.That(meta.ScopeType).IsEqualTo("org");
      await Assert.That(meta.ScopeId).IsEqualTo(expectedOrgId);
      await Assert.That(meta.ActorId).IsEqualTo("4200");
      await Assert.That(meta.TargetId).IsEqualTo(expectedTargetId);
      await Assert.That(meta.SubjectId).IsEqualTo(expectedSubjectId);

      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.ScopeId).IsEqualTo(expectedOrgId);
      await Assert.That(record.ActorId).IsEqualTo("4200");
      await Assert.That(record.TargetId).IsEqualTo(expectedTargetId);
      await Assert.That(record.SubjectId).IsEqualTo(expectedSubjectId);
   }
}
