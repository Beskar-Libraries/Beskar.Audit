using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Security;

namespace Beskar.Audit.Tests.Security;

public sealed class InMemorySubjectKeyStoreAndRedactorTests
{
   [Test]
   public async Task KeyStoreDisposeZerosAndBlocksSubsequentOperations()
   {
      var keyStore = new InMemoryAuditSubjectKeyStore();
      var key = keyStore.GetOrCreateKey("user-1");

      await Assert.That(key.Length).IsEqualTo(32);

      keyStore.Dispose();
      keyStore.Dispose();

      await Assert.That(() => keyStore.GetOrCreateKey("user-1")).Throws<ObjectDisposedException>();
      await Assert.That(() => keyStore.GetOrCreateKey("user-2")).Throws<ObjectDisposedException>();
      await Assert.That(keyStore.TryGetKey("user-1")).IsNull();
      await Assert.That(keyStore.ShredSubject("user-1")).IsFalse();
   }

   [Test]
   public async Task KeyStoreTryGetKeyReturnsDefensiveCopyIsolatedFromCallerMutation()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var original = keyStore.GetOrCreateKey("user-copy");
      var copy = keyStore.TryGetKey("user-copy");

      await Assert.That(copy).IsNotNull();
      await Assert.That(copy!.SequenceEqual(original)).IsTrue();

      copy.AsSpan().Fill(0xFF);

      var fetchedAgain = keyStore.TryGetKey("user-copy");

      await Assert.That(fetchedAgain).IsNotNull();
      await Assert.That(fetchedAgain!.SequenceEqual(original)).IsTrue();
   }

   [Test]
   public async Task KeyStoreGeneratesDistinct32ByteKeysPerSubject()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var keyA = keyStore.GetOrCreateKey("subject-a");
      var keyB = keyStore.GetOrCreateKey("subject-b");
      var keyAAgain = keyStore.GetOrCreateKey("subject-a");

      await Assert.That(keyA.Length).IsEqualTo(32);
      await Assert.That(keyB.Length).IsEqualTo(32);
      await Assert.That(keyA.SequenceEqual(keyB)).IsFalse();
      await Assert.That(keyA.SequenceEqual(keyAAgain)).IsTrue();
   }

   [Test]
   public async Task KeyStoreHandlesNullAndWhitespaceSubjectIds()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();

      await Assert.That(() => keyStore.GetOrCreateKey(null!)).Throws<ArgumentException>();
      await Assert.That(() => keyStore.GetOrCreateKey(string.Empty)).Throws<ArgumentException>();
      await Assert.That(() => keyStore.GetOrCreateKey("   ")).Throws<ArgumentException>();

      await Assert.That(keyStore.TryGetKey(null!)).IsNull();
      await Assert.That(keyStore.TryGetKey(string.Empty)).IsNull();
      await Assert.That(keyStore.TryGetKey("   ")).IsNull();

      await Assert.That(keyStore.ShredSubject(null!)).IsFalse();
      await Assert.That(keyStore.ShredSubject(string.Empty)).IsFalse();
      await Assert.That(keyStore.ShredSubject("   ")).IsFalse();
   }

   [Test]
   public async Task RedactorNonSharedUnkeyedDisposeThrowsOnSubsequentHash()
   {
      var unkeyed = new DefaultAuditRedactor();

      await Assert.That(unkeyed.Hash("hello")).IsEqualTo(DefaultAuditRedactor.Instance.Hash("hello"));

      unkeyed.Dispose();

      await Assert.That(() => unkeyed.Hash("hello")).Throws<ObjectDisposedException>();
      await Assert.That(() => unkeyed.Redact("hello", AuditRedactionMode.Hash, "***")).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task RedactorNullEmptyAndEmptySpanSecretsFallBackToUnkeyedSha256()
   {
      var expected = DefaultAuditRedactor.Instance.Hash("sample-value");

      using var fromNull = new DefaultAuditRedactor((string?)null);
      using var fromEmptyString = new DefaultAuditRedactor(string.Empty);
      using var fromEmptySpan = new DefaultAuditRedactor(ReadOnlySpan<byte>.Empty);

      await Assert.That(fromNull.Hash("sample-value")).IsEqualTo(expected);
      await Assert.That(fromEmptyString.Hash("sample-value")).IsEqualTo(expected);
      await Assert.That(fromEmptySpan.Hash("sample-value")).IsEqualTo(expected);
   }

   [Test]
   public async Task RedactorSecretExceedingStackThresholdHashesDeterministically()
   {
      var longSecret = new string('K', 400);

      using var first = new DefaultAuditRedactor(longSecret);
      using var second = new DefaultAuditRedactor(longSecret);
      using var different = new DefaultAuditRedactor(longSecret + "!");

      var h1 = first.Hash("payload");
      var h2 = second.Hash("payload");
      var h3 = different.Hash("payload");

      await Assert.That(h1).IsNotNull();
      await Assert.That(h1).IsEqualTo(h2);
      await Assert.That(h1).IsNotEqualTo(h3);
      await Assert.That(h1).IsNotEqualTo(DefaultAuditRedactor.Instance.Hash("payload"));
   }

   [Test]
   public async Task RedactorEmptyStringBehavesConsistentlyAcrossAllModes()
   {
      var redactor = DefaultAuditRedactor.Instance;

      await Assert.That(redactor.Redact(string.Empty, AuditRedactionMode.Full, "***")).IsEqualTo("***");
      await Assert.That(redactor.Redact(string.Empty, AuditRedactionMode.Remove, "***")).IsNull();
      await Assert.That(redactor.Redact(string.Empty, AuditRedactionMode.Email, "***")).IsEqualTo("***");
      await Assert.That(redactor.Redact(string.Empty, AuditRedactionMode.Last4, "***")).IsEqualTo("***");

      var emptyHash = redactor.Redact(string.Empty, AuditRedactionMode.Hash, "***");
      await Assert.That(emptyHash).IsEqualTo("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
   }

   [Test]
   public async Task RedactorEmailHandlesEdgeCases()
   {
      var redactor = DefaultAuditRedactor.Instance;

      await Assert.That(redactor.Redact("a@b.com", AuditRedactionMode.Email, "***")).IsEqualTo("a***@b.com");
      await Assert.That(redactor.Redact("no-at-sign", AuditRedactionMode.Email, "***")).IsEqualTo("***");
      await Assert.That(redactor.Redact("   ", AuditRedactionMode.Email, "***")).IsEqualTo("***");
      await Assert.That(redactor.Redact("\u00E4lice@m\u00FCnchen.de", AuditRedactionMode.Email, "***")).IsEqualTo("\u00E4***@m\u00FCnchen.de");
   }

   [Test]
   public async Task RedactorLast4HandlesFiveCharacterBoundaryAndCustomMask()
   {
      var redactor = DefaultAuditRedactor.Instance;

      await Assert.That(redactor.Redact("12345", AuditRedactionMode.Last4, "XX-")).IsEqualTo("XX-2345");
      await Assert.That(redactor.Redact("1234", AuditRedactionMode.Last4, "XX-")).IsEqualTo("XX-");
      await Assert.That(redactor.Redact("123456", AuditRedactionMode.Last4, null!)).IsEqualTo("***3456");
   }

   [Test]
   public async Task RedactorRawKeyConstructorCopiesBytesDefensively()
   {
      var keyBytes = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
      using var redactor = new DefaultAuditRedactor(keyBytes);

      var beforeMutation = redactor.Hash("secret");
      keyBytes.AsSpan().Fill(0);
      var afterMutation = redactor.Hash("secret");

      await Assert.That(afterMutation).IsEqualTo(beforeMutation);
   }
}
