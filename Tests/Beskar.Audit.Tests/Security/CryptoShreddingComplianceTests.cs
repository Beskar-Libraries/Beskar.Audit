using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.TimeTravel;

namespace Beskar.Audit.Tests.Security;

public sealed class CryptoShreddingComplianceTests
{
   [Test]
   public async Task EndToEndCryptoShreddingPreservesHashChainAndErasesPayloadTimeTravelAndExports()
   {
      var clock = new DeterministicTimeProvider(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         },
         personalDataProtector: protector);

      const string secretEmail = "alice.gdpr.unique@example.org";
      const string secretName = "Alice Secretperson";

      var ev1 = new SamplePersonalDataEvent("t-1", "admin-1", "subject-alice", secretEmail, secretName, "starter");
      var rec1 = await recorder.RecordAsync(in ev1);

      clock.Advance(TimeSpan.FromMinutes(1));
      var ev2 = new SamplePersonalDataEvent("t-1", "admin-1", "subject-alice", secretEmail, secretName, "enterprise");
      var rec2 = await recorder.RecordAsync(in ev2);

      var scope = new AuditScopeKey("tenant", "t-1");

      await Assert.That(rec1.PayloadJson).DoesNotContain(secretEmail);
      await Assert.That(rec1.PayloadJson).DoesNotContain(secretName);
      await Assert.That(rec1.PayloadJson).Contains("enc:v1:subject-alice:");

      await Assert.That(rec1.TryReadPayload<SamplePersonalDataEvent>(out var before1, protector: protector)).IsTrue();
      await Assert.That(before1.Email).IsEqualTo(secretEmail);
      await Assert.That(before1.FullName).IsEqualTo(secretName);
      await Assert.That(before1.Plan).IsEqualTo("starter");

      var timeTravelBefore = await AuditTimeTravel.ReconstructStateAtAsync(
         sink,
         scope,
         "subject-alice",
         clock.GetUtcNow(),
         protector: protector);

      await Assert.That(timeTravelBefore.TryGetField("email", out var emailBefore)).IsTrue();
      await Assert.That(emailBefore.AsString()).IsEqualTo(secretEmail);

      var chainBefore = await AuditChainVerifier.VerifyAsync(
         sink.QueryAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-1",
            SortDirection = AuditSortDirection.Ascending,
            Limit = 0
         }));

      await Assert.That(chainBefore.IsValid).IsTrue();
      await Assert.That(chainBefore.VerifiedCount).IsEqualTo(2);

      await Assert.That(keyStore.ShredSubject("subject-alice")).IsTrue();

      await Assert.That(rec1.TryReadPayload<SamplePersonalDataEvent>(out var after1, protector: protector)).IsTrue();
      await Assert.That(after1.Email).IsEqualTo("[ERASED]");
      await Assert.That(after1.FullName).IsEqualTo("[ERASED]");
      await Assert.That(after1.Plan).IsEqualTo("starter");

      await Assert.That(rec2.TryReadPayload<SamplePersonalDataEvent>(out var after2, protector: protector)).IsTrue();
      await Assert.That(after2.Email).IsEqualTo("[ERASED]");
      await Assert.That(after2.Plan).IsEqualTo("enterprise");

      var timeTravelAfter = await AuditTimeTravel.ReconstructStateAtAsync(
         sink,
         scope,
         "subject-alice",
         clock.GetUtcNow(),
         protector: protector);

      await Assert.That(timeTravelAfter.TryGetField("email", out var emailAfter)).IsTrue();
      await Assert.That(emailAfter.AsString()).IsEqualTo("[ERASED]");
      await Assert.That(timeTravelAfter.TryGetField("fullName", out var nameAfter)).IsTrue();
      await Assert.That(nameAfter.AsString()).IsEqualTo("[ERASED]");

      var chainAfter = await AuditChainVerifier.VerifyAsync(
         sink.QueryAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-1",
            SortDirection = AuditSortDirection.Ascending,
            Limit = 0
         }));

      await Assert.That(chainAfter.IsValid).IsTrue();
      await Assert.That(chainAfter.VerifiedCount).IsEqualTo(2);
      await Assert.That(chainAfter.HeadHash).IsEqualTo(rec2.Hash);

      var allQuery = new AuditQuery
      {
         ScopeType = "tenant",
         ScopeId = "t-1",
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      using var csvStream = new MemoryStream();
      await AuditExporter.ExportCsvAsync(sink.QueryAsync(allQuery), csvStream);
      var csvText = Encoding.UTF8.GetString(csvStream.ToArray());

      using var ndjsonStream = new MemoryStream();
      await AuditExporter.ExportNdjsonAsync(sink.QueryAsync(allQuery), ndjsonStream);
      var ndjsonText = Encoding.UTF8.GetString(ndjsonStream.ToArray());

      using var cefStream = new MemoryStream();
      await AuditExporter.ExportCefAsync(sink.QueryAsync(allQuery), cefStream);
      var cefText = Encoding.UTF8.GetString(cefStream.ToArray());

      await Assert.That(csvText).DoesNotContain(secretEmail);
      await Assert.That(csvText).DoesNotContain(secretName);
      await Assert.That(ndjsonText).DoesNotContain(secretEmail);
      await Assert.That(ndjsonText).DoesNotContain(secretName);
      await Assert.That(cefText).DoesNotContain(secretEmail);
      await Assert.That(cefText).DoesNotContain(secretName);
   }

   [Test]
   public async Task EndToEndCryptoShreddingWithDiffErasesShreddedSubjectWhileKeepingOtherSubjectsReadable()
   {
      var clock = new DeterministicTimeProvider(new DateTimeOffset(2026, 6, 2, 10, 0, 0, TimeSpan.Zero));
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);

      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         },
         personalDataProtector: protector);

      var aliceBefore = new SampleCoreDiff("Alice", 1, "alice1@example.com");
      var aliceAfter = new SampleCoreDiff("Alice", 2, "alice2@example.com");
      var bobBefore = new SampleCoreDiff("Bob", 1, "bob1@example.com");
      var bobAfter = new SampleCoreDiff("Bob", 2, "bob2@example.com");

      await recorder.RecordDiffAsync("guild", "g-1", "admin", "alice", in aliceBefore, in aliceAfter);
      clock.Advance(TimeSpan.FromSeconds(5));
      await recorder.RecordDiffAsync("guild", "g-1", "admin", "bob", in bobBefore, in bobAfter);

      await Assert.That(keyStore.ShredSubject("alice")).IsTrue();

      var scope = new AuditScopeKey("guild", "g-1");
      var aliceSnapshot = await AuditTimeTravel.ReconstructStateAtAsync(sink, scope, "alice", clock.GetUtcNow(), protector: protector);
      var bobSnapshot = await AuditTimeTravel.ReconstructStateAtAsync(sink, scope, "bob", clock.GetUtcNow(), protector: protector);

      await Assert.That(aliceSnapshot.TryGetField("contactEmail", out var aliceEmail)).IsTrue();
      await Assert.That(aliceEmail.AsString()).IsEqualTo("[ERASED]");

      await Assert.That(bobSnapshot.TryGetField("contactEmail", out var bobEmail)).IsTrue();
      await Assert.That(bobEmail.AsString()).IsEqualTo("bob2@example.com");

      var chainResult = await sink.VerifyChainAsync(scope);
      await Assert.That(chainResult.IsValid).IsTrue();
      await Assert.That(chainResult.VerifiedCount).IsEqualTo(2);
   }
}
