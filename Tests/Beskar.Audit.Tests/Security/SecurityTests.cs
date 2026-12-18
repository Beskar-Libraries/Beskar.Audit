using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Security;

namespace Beskar.Audit.Tests.Security;

public sealed class SecurityTests
{
   [Test]
   public async Task DefaultAuditRedactorHandlesAllModesKeyedHashingAndDisposal()
   {
      var shared = DefaultAuditRedactor.Instance;
      shared.Dispose();

      await Assert.That(shared.Redact(null, AuditRedactionMode.Full, "***")).IsNull();
      await Assert.That(shared.Redact("secret", AuditRedactionMode.Full, "***")).IsEqualTo("***");
      await Assert.That(shared.Redact("secret", AuditRedactionMode.Full, "")).IsEqualTo("***");
      await Assert.That(shared.Redact("secret", AuditRedactionMode.Remove, "***")).IsNull();
      await Assert.That(shared.Redact("alice@example.com", AuditRedactionMode.Email, "***")).IsEqualTo("a***@example.com");
      await Assert.That(shared.Redact("@bad", AuditRedactionMode.Email, "***")).IsEqualTo("***");
      await Assert.That(shared.Redact("bad@", AuditRedactionMode.Email, "***")).IsEqualTo("***");
      await Assert.That(shared.Redact("1234567890", AuditRedactionMode.Last4, "***")).IsEqualTo("***7890");
      await Assert.That(shared.Redact("1234", AuditRedactionMode.Last4, "***")).IsEqualTo("***");
      await Assert.That(shared.Redact("val", (AuditRedactionMode)99, "MASK")).IsEqualTo("MASK");

      var unkeyedHash = shared.Hash("hello");
      await Assert.That(unkeyedHash).IsNotNull();
      await Assert.That(unkeyedHash!.StartsWith("sha256:", StringComparison.Ordinal)).IsTrue();
      await Assert.That(shared.Redact("hello", AuditRedactionMode.Hash, "***")).IsEqualTo(unkeyedHash);
      await Assert.That(shared.Hash(null)).IsNull();

      var keyedA = new DefaultAuditRedactor("secret-a");
      var keyedB = new DefaultAuditRedactor("secret-b");
      var rawKeyed = new DefaultAuditRedactor(new byte[32]);

      await Assert.That(keyedA.Hash("hello")).IsNotEqualTo(unkeyedHash);
      await Assert.That(keyedA.Hash("hello")).IsNotEqualTo(keyedB.Hash("hello"));
      await Assert.That(rawKeyed.Hash(new string('x', 400))).IsNotNull();

      keyedA.Dispose();
      keyedA.Dispose();
      keyedB.Dispose();
      rawKeyed.Dispose();

      await Assert.That(() => keyedA.Hash("hello")).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task AesGcmPersonalDataProtectorEncryptsDecryptsShredsAndFailsClosedOnTamper()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore, "[WIPED]");

      await Assert.That(protector.Protect("s1", "Email", null)).IsNull();
      await Assert.That(protector.Unprotect("Email", null)).IsNull();
      await Assert.That(protector.Unprotect("Email", "plaintext-value")).IsEqualTo("plaintext-value");

      var envelope = protector.Protect("user-1", "Email", "alice@example.com");

      await Assert.That(envelope).IsNotNull();
      await Assert.That(envelope!.StartsWith("enc:v1:user-1:", StringComparison.Ordinal)).IsTrue();
      await Assert.That(protector.Unprotect("Email", envelope)).IsEqualTo("alice@example.com");
      await Assert.That(protector.Unprotect("email", envelope)).IsEqualTo("alice@example.com");
      await Assert.That(protector.Unprotect("OtherField", envelope)).IsEqualTo("[WIPED]");

      var longPlain = new string('z', 600);
      var longEnvelope = protector.Protect(null, "Bio", longPlain);
      await Assert.That(protector.Unprotect("Bio", longEnvelope)).IsEqualTo(longPlain);

      await Assert.That(protector.Unprotect("Email", "enc:v1:bad")).IsEqualTo("[WIPED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:user-1:!!!not-base64!!!")).IsEqualTo("[WIPED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:user-1:AAAA")).IsEqualTo("[WIPED]");

      var tampered = envelope[..^2] + (envelope[^2] == 'A' ? "BB" : "AA");
      await Assert.That(protector.Unprotect("Email", tampered)).IsEqualTo("[WIPED]");

      await Assert.That(keyStore.ShredSubject("user-1")).IsTrue();
      await Assert.That(keyStore.ShredSubject("user-1")).IsFalse();
      await Assert.That(keyStore.TryGetKey("user-1")).IsNull();
      await Assert.That(protector.Unprotect("Email", envelope)).IsEqualTo("[WIPED]");
      await Assert.That(() => keyStore.GetOrCreateKey("user-1")).Throws<InvalidOperationException>();
   }
}
