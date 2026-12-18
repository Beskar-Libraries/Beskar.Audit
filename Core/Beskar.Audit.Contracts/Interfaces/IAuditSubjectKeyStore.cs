namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Per-subject 32-byte data encryption key store enabling GDPR crypto-shredding without breaking immutable hash chains.
/// </summary>
public interface IAuditSubjectKeyStore
{
   /// <summary>Retrieves the 32-byte encryption key for <paramref name="subjectId"/>, creating one if absent.</summary>
   public byte[] GetOrCreateKey(string subjectId);

   /// <summary>Attempts to retrieve the existing encryption key for <paramref name="subjectId"/>, returning <c>null</c> if shredded or absent.</summary>
   public byte[]? TryGetKey(string subjectId);

   /// <summary>Permanently destroys the encryption key for <paramref name="subjectId"/>, rendering their personal data unreadable.</summary>
   public bool ShredSubject(string subjectId);
}
