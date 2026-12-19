using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Integrity;

namespace Beskar.Audit.Tests.Integrity;

public sealed class CheckpointSignersEdgeTests
{
   [Test]
   public async Task EcdsaSignerDisposeBlocksSigningAndExportWhileVerifyReturnsFalse()
   {
      var signer = new EcdsaAuditCheckpointSigner("es-disp");
      var signature = signer.Sign("checkpoint-data"u8);

      await Assert.That(signer.Verify("checkpoint-data"u8, signature)).IsTrue();

      signer.Dispose();
      signer.Dispose();

      await Assert.That(() => signer.Sign("checkpoint-data"u8)).Throws<ObjectDisposedException>();
      await Assert.That(() => signer.ExportPublicKeyPem()).Throws<ObjectDisposedException>();
      await Assert.That(() => signer.ExportPrivateKeyPem()).Throws<ObjectDisposedException>();
      await Assert.That(signer.Verify("checkpoint-data"u8, signature)).IsFalse();
   }

   [Test]
   public async Task EcdsaSignerOwnsKeyFalseDoesNotDisposeCallerKey()
   {
      using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var signer = new EcdsaAuditCheckpointSigner(key, "es-borrowed", ownsKey: false);

      var sig = signer.Sign("data"u8);
      signer.Dispose();

      await Assert.That(key.VerifyData("data"u8, sig, HashAlgorithmName.SHA256)).IsTrue();
   }

   [Test]
   public async Task EcdsaSignerOwnsKeyTrueDisposesCallerKey()
   {
      var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var signer = new EcdsaAuditCheckpointSigner(key, "es-owned", ownsKey: true);

      signer.Dispose();

      await Assert.That(() => key.SignData("data"u8, HashAlgorithmName.SHA256)).Throws<ObjectDisposedException>();
   }

   [Test]
   public async Task EcdsaPublicKeyOnlySignerRejectsSigning()
   {
      using var full = new EcdsaAuditCheckpointSigner("es-pub");
      var pubPem = full.ExportPublicKeyPem();
      using var verifierOnly = EcdsaAuditCheckpointSigner.FromPublicKeyPem(pubPem, "es-pub");

      await Assert.That(() => verifierOnly.Sign("payload"u8)).Throws<CryptographicException>();
   }

   [Test]
   public async Task EcdsaVerifyRejectsWrongKeyTamperedPayloadAndTruncatedSignature()
   {
      using var signerA = new EcdsaAuditCheckpointSigner("es-a");
      using var signerB = new EcdsaAuditCheckpointSigner("es-b");

      var payload = "canonical-checkpoint"u8.ToArray();
      var signature = signerA.Sign(payload);
      var truncated = signature[..(signature.Length / 2)];
      var bitFlipped = signature.ToArray();
      bitFlipped[0] ^= 0x01;

      await Assert.That(signerB.Verify(payload, signature)).IsFalse();
      await Assert.That(signerA.Verify("canonical-checkpoint!"u8, signature)).IsFalse();
      await Assert.That(signerA.Verify(payload, truncated)).IsFalse();
      await Assert.That(signerA.Verify(payload, bitFlipped)).IsFalse();
      await Assert.That(signerA.Algorithm).IsEqualTo(AuditCheckpointAlgorithm.EcdsaP256);
   }

   [Test]
   public async Task EcdsaPemImportRejectsNonP256CurveAndBlankInputs()
   {
      using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
      var p384Pub = p384.ExportSubjectPublicKeyInfoPem();
      var p384Priv = p384.ExportPkcs8PrivateKeyPem();

      await Assert.That(() => EcdsaAuditCheckpointSigner.FromPublicKeyPem(p384Pub)).Throws<ArgumentException>();
      await Assert.That(() => EcdsaAuditCheckpointSigner.FromPrivateKeyPem(p384Priv)).Throws<ArgumentException>();
      await Assert.That(() => EcdsaAuditCheckpointSigner.FromPublicKeyPem("   ")).Throws<ArgumentException>();
      await Assert.That(() => EcdsaAuditCheckpointSigner.FromPrivateKeyPem("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task EcdsaConstructorsValidateArguments()
   {
      using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);

      await Assert.That(() => new EcdsaAuditCheckpointSigner("   ")).Throws<ArgumentException>();
      await Assert.That(() => new EcdsaAuditCheckpointSigner(null!, "k1")).Throws<ArgumentNullException>();
      await Assert.That(() => new EcdsaAuditCheckpointSigner(p256, "   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task HmacSignerVerifyRejectsSingleBitFlipInMac()
   {
      using var signer = new HmacAuditCheckpointSigner("super-secret-checkpoint-key", "hmac-1");
      var payload = "checkpoint-payload"u8.ToArray();
      var mac = signer.Sign(payload);

      await Assert.That(mac.Length).IsEqualTo(32);
      await Assert.That(signer.Verify(payload, mac)).IsTrue();

      var flippedStart = mac.ToArray();
      flippedStart[0] ^= 0x01;

      var flippedEnd = mac.ToArray();
      flippedEnd[^1] ^= 0x80;

      await Assert.That(signer.Verify(payload, flippedStart)).IsFalse();
      await Assert.That(signer.Verify(payload, flippedEnd)).IsFalse();
   }

   [Test]
   public async Task HmacSignerVerifyRejectsWrongKeyTamperedPayloadAndWrongMacSizes()
   {
      using var signerA = new HmacAuditCheckpointSigner("secret-a", "k1");
      using var signerB = new HmacAuditCheckpointSigner("secret-b", "k1");

      var payload = "checkpoint-body"u8.ToArray();
      var mac = signerA.Sign(payload);
      var oversized = new byte[33];
      mac.CopyTo(oversized, 0);

      await Assert.That(signerB.Verify(payload, mac)).IsFalse();
      await Assert.That(signerA.Verify("checkpoint-body!"u8, mac)).IsFalse();
      await Assert.That(signerA.Verify(payload, oversized)).IsFalse();
      await Assert.That(signerA.Verify(payload, ReadOnlySpan<byte>.Empty)).IsFalse();
      await Assert.That(signerA.Algorithm).IsEqualTo(AuditCheckpointAlgorithm.HmacSha256);
   }

   [Test]
   public async Task HmacSignerSecretExceedingStackThresholdSignsAndVerifies()
   {
      var longSecret = new string('S', 400);
      using var signer1 = new HmacAuditCheckpointSigner(longSecret, "hmac-long");
      using var signer2 = new HmacAuditCheckpointSigner(longSecret, "hmac-long");

      var mac = signer1.Sign("large-secret-payload"u8);

      await Assert.That(signer2.Verify("large-secret-payload"u8, mac)).IsTrue();
   }

   [Test]
   public async Task HmacSignerStringSecretAndRawBytesAreDomainSeparated()
   {
      const string rawSecretText = "0123456789abcdef0123456789abcdef";
      var rawBytes = Encoding.UTF8.GetBytes(rawSecretText);

      using var stringSigner = new HmacAuditCheckpointSigner(rawSecretText, "k1");
      using var rawSigner = new HmacAuditCheckpointSigner(rawBytes, "k1");

      var macFromString = stringSigner.Sign("same-payload"u8);
      var macFromRaw = rawSigner.Sign("same-payload"u8);

      await Assert.That(macFromString.SequenceEqual(macFromRaw)).IsFalse();
      await Assert.That(rawSigner.Verify("same-payload"u8, macFromString)).IsFalse();
   }

   [Test]
   public async Task HmacSignerConstructorsValidateArgumentsAndCopyRawKeyDefensively()
   {
      await Assert.That(() => new HmacAuditCheckpointSigner("   ", "k1")).Throws<ArgumentException>();
      await Assert.That(() => new HmacAuditCheckpointSigner("secret", "   ")).Throws<ArgumentException>();
      await Assert.That(() => new HmacAuditCheckpointSigner(new byte[31], "k1")).Throws<ArgumentException>();
      await Assert.That(() => new HmacAuditCheckpointSigner(new byte[32], "   ")).Throws<ArgumentException>();

      var raw = Encoding.UTF8.GetBytes("abcdefghijklmnopqrstuvwxyz012345");
      using var signer = new HmacAuditCheckpointSigner(raw, "k-def");
      var macBefore = signer.Sign("msg"u8);

      raw.AsSpan().Fill(0);

      await Assert.That(signer.Verify("msg"u8, macBefore)).IsTrue();
   }

   [Test]
   public async Task HmacSignerDoubleDisposeIsIdempotentAndFailsClosed()
   {
      var signer = new HmacAuditCheckpointSigner("dispose-secret", "k-d");
      var mac = signer.Sign("msg"u8);

      signer.Dispose();
      signer.Dispose();

      await Assert.That(signer.Verify("msg"u8, mac)).IsFalse();
      await Assert.That(() => signer.Sign("msg"u8)).Throws<ObjectDisposedException>();
   }
}
