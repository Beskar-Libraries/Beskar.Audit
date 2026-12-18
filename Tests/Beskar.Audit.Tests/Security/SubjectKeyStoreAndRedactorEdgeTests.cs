using System.Security.Cryptography;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;

namespace Beskar.Audit.Tests.Security;

public sealed class SubjectKeyStoreAndRedactorEdgeTests
{
   [Test]
   public async Task InMemoryKeyStoreReturnedKeyIsIsolatedFromSubsequentShredding()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var activeKey = keyStore.GetOrCreateKey("user-active");
      byte[] originalCopy = [.. activeKey];

      await Assert.That(keyStore.ShredSubject("user-active")).IsTrue();
      await Assert.That(activeKey.SequenceEqual(originalCopy)).IsTrue();
   }

   [Test]
   public async Task PreEmptiveShredSubjectPreventsFutureKeyCreation()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();

      keyStore.ShredSubject("user-forgotten-before-write");

      await Assert.That(() => keyStore.GetOrCreateKey("user-forgotten-before-write"))
         .Throws<InvalidOperationException>();
   }

   [Test]
   public async Task RedactEmailHidesQuotedAtSignsInLocalPart()
   {
      var redacted = DefaultAuditRedactor.Instance.Redact("\"secret@internal\"@example.com", AuditRedactionMode.Email, "***");

      await Assert.That(redacted).IsNotNull();
      await Assert.That(redacted!).DoesNotContain("internal");
      await Assert.That(redacted).EndsWith("@example.com");
   }

   [Test]
   public async Task EcdsaCheckpointSignerRejectsNonP256CurveKeys()
   {
      using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);

      await Assert.That(() => new EcdsaAuditCheckpointSigner(p384, "k-p384")).Throws<ArgumentException>();
   }
}
