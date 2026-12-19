using Beskar.Audit.Security;

namespace Beskar.Audit.Tests.Security;

public sealed class AesGcmPersonalDataProtectorEdgeTests
{
   private static string MutateEnvelopeByte(string envelope, int byteIndex)
   {
      var lastColon = envelope.LastIndexOf(':');
      var prefix = envelope[..(lastColon + 1)];
      var bytes = Convert.FromBase64String(envelope[(lastColon + 1)..]);

      bytes[byteIndex] ^= 0x01;

      return prefix + Convert.ToBase64String(bytes);
   }

   [Test]
   public async Task ProtectGeneratesUniqueNoncesForIdenticalInputs()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var first = protector.Protect("user-1", "Email", "alice@example.com");
      var second = protector.Protect("user-1", "Email", "alice@example.com");

      await Assert.That(first).IsNotNull();
      await Assert.That(second).IsNotNull();
      await Assert.That(first).IsNotEqualTo(second);
      await Assert.That(protector.Unprotect("Email", first)).IsEqualTo("alice@example.com");
      await Assert.That(protector.Unprotect("Email", second)).IsEqualTo("alice@example.com");
   }

   [Test]
   public async Task ShreddingOneSubjectLeavesOtherSubjectsDecryptable()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var envelopeA = protector.Protect("subject-a", "Email", "a@example.com");
      var envelopeB = protector.Protect("subject-b", "Email", "b@example.com");

      await Assert.That(keyStore.ShredSubject("subject-a")).IsTrue();

      await Assert.That(protector.Unprotect("Email", envelopeA)).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", envelopeB)).IsEqualTo("b@example.com");
   }

   [Test]
   public async Task CrossSubjectEnvelopeTransplantFailsClosed()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var envelope1 = protector.Protect("user-1", "Email", "one@example.com")!;
      _ = protector.Protect("user-2", "Email", "two@example.com");

      var transplanted = envelope1.Replace("enc:v1:user-1:", "enc:v1:user-2:", StringComparison.Ordinal);

      await Assert.That(protector.Unprotect("Email", transplanted)).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task SingleBitFlipInNonceFailsClosed()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var envelope = protector.Protect("user-1", "Email", "alice@example.com")!;

      var mutatedFirstNonceByte = MutateEnvelopeByte(envelope, 0);
      var mutatedLastNonceByte = MutateEnvelopeByte(envelope, 11);

      await Assert.That(protector.Unprotect("Email", mutatedFirstNonceByte)).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", mutatedLastNonceByte)).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task SingleBitFlipInAuthenticationTagFailsClosed()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var envelope = protector.Protect("user-1", "Email", "alice@example.com")!;

      var mutatedFirstTagByte = MutateEnvelopeByte(envelope, 12);
      var mutatedLastTagByte = MutateEnvelopeByte(envelope, 27);

      await Assert.That(protector.Unprotect("Email", mutatedFirstTagByte)).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", mutatedLastTagByte)).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task SingleBitFlipInCiphertextFailsClosed()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var envelope = protector.Protect("user-1", "Email", "alice@example.com")!;

      var mutatedCipherByte = MutateEnvelopeByte(envelope, 28);

      await Assert.That(protector.Unprotect("Email", mutatedCipherByte)).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task SubjectIdContainingColonsRoundTripsCleanly()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var colonSubject = "tenant:1:user:42";

      var envelope = protector.Protect(colonSubject, "Email", "colon@example.com");

      await Assert.That(envelope).IsNotNull();
      await Assert.That(envelope!.StartsWith("enc:v1:tenant:1:user:42:", StringComparison.Ordinal)).IsTrue();
      await Assert.That(protector.Unprotect("Email", envelope)).IsEqualTo("colon@example.com");
   }

   [Test]
   public async Task AadLengthPrefixPreventsSubjectAndPropertySplicing()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var envelope = protector.Protect("a|b", "c", "secret-value")!;
      var base64Part = envelope[(envelope.LastIndexOf(':') + 1)..];
      _ = protector.Protect("a", "b|c", "other");

      var spliced = $"enc:v1:a:{base64Part}";

      await Assert.That(protector.Unprotect("b|c", spliced)).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("c", envelope)).IsEqualTo("secret-value");
   }

   [Test]
   public async Task LongPropertyNameExceedingStackThresholdRoundTripsCleanly()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var longProperty = "Prop_" + new string('P', 320);

      var envelope = protector.Protect("user-long", longProperty, "sensitive-value");

      await Assert.That(protector.Unprotect(longProperty, envelope)).IsEqualTo("sensitive-value");
      await Assert.That(protector.Unprotect(longProperty.ToLowerInvariant(), envelope)).IsEqualTo("sensitive-value");
   }

   [Test]
   public async Task EmptyPlaintextRoundTripsCleanly()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var envelope = protector.Protect("user-empty", "Email", string.Empty);

      await Assert.That(envelope).IsNotNull();
      await Assert.That(envelope!.StartsWith("enc:v1:user-empty:", StringComparison.Ordinal)).IsTrue();
      await Assert.That(protector.Unprotect("Email", envelope)).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task MultiByteUnicodeAndEmojiPlaintextRoundTripsCleanly()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var unicode = "J\u00FCrgen \u65E5\u672C\u8A9E \u0627\u0644\u0639\u0631\u0628\u064A\u0629 \U0001F510\U0001F680";

      var envelope = protector.Protect("user-uni", "FullName", unicode);

      await Assert.That(protector.Unprotect("FullName", envelope)).IsEqualTo(unicode);
   }

   [Test]
   public async Task MalformedEnvelopesReturnErasedPlaceholder()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      _ = keyStore.GetOrCreateKey("user-1");

      var tooShortPayload = Convert.ToBase64String(new byte[27]);

      await Assert.That(protector.Unprotect("Email", "enc:v1::AAAA")).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:user-1:")).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:")).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", $"enc:v1:user-1:{tooShortPayload}")).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:unknown-user:AAAA")).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task WhitespaceSubjectIdFallsBackToDefaultSubject()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var envelope = protector.Protect("   ", "Email", "anon@example.com");

      await Assert.That(envelope).IsNotNull();
      await Assert.That(envelope!.StartsWith("enc:v1:_default:", StringComparison.Ordinal)).IsTrue();
      await Assert.That(protector.Unprotect("Email", envelope)).IsEqualTo("anon@example.com");
   }

   [Test]
   public async Task NullErasedPlaceholderFallsBackToDefaultMarker()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore, null!);

      await Assert.That(protector.ErasedPlaceholder).IsEqualTo("[ERASED]");
      await Assert.That(protector.Unprotect("Email", "enc:v1:missing:AAAA")).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task ConstructorAndMethodsValidateRequiredArguments()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      await Assert.That(() => new AesGcmAuditPersonalDataProtector(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => protector.Protect("u-1", string.Empty, "val")).Throws<ArgumentException>();
      await Assert.That(() => protector.Protect("u-1", "   ", "val")).Throws<ArgumentException>();
      await Assert.That(() => protector.Unprotect(string.Empty, "val")).Throws<ArgumentException>();
      await Assert.That(() => protector.Unprotect("   ", "val")).Throws<ArgumentException>();
   }
}
