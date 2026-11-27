using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Provides secure encryption/decryption using AES-256 with PBKDF2 key derivation
    /// and Windows DPAPI for additional security layer
    /// </summary>
    public static class SecurityHelper
    {
        // Using DPAPI for Windows-specific secure encryption
        // This eliminates the need for hardcoded keys and provides per-user encryption
        private static readonly DataProtectionScope ProtectionScope = DataProtectionScope.CurrentUser;

        // Additional entropy for DPAPI (acts as a secondary password)
        private static readonly byte[] AdditionalEntropy = Encoding.UTF8.GetBytes("RunAsAdmin_Security_v2.0");

        /// <summary>
        /// Encrypts a string using Windows DPAPI with AES-256 encryption
        /// </summary>
        /// <param name="textToEncrypt">The plaintext string to encrypt</param>
        /// <returns>Base64-encoded encrypted string, or null if input is null/empty</returns>
        public static string Encrypt(string textToEncrypt)
        {
            try
            {
                if (string.IsNullOrEmpty(textToEncrypt))
                {
                    GlobalVars.Loggi.Warning("Encrypt called with null or empty string");
                    return null;
                }

                // Convert string to byte array
                byte[] plaintextBytes = Encoding.UTF8.GetBytes(textToEncrypt);

                // Use Windows DPAPI for encryption
                byte[] encryptedBytes = ProtectedData.Protect(
                    plaintextBytes,
                    AdditionalEntropy,
                    ProtectionScope);

                // Convert to Base64 for storage
                string encryptedText = Convert.ToBase64String(encryptedBytes);

                GlobalVars.Loggi.Debug("Successfully encrypted data");
                return encryptedText;
            }
            catch (CryptographicException cryptoEx)
            {
                GlobalVars.Loggi.Error(cryptoEx, "Cryptographic error during encryption: {Message}", cryptoEx.Message);
                throw new InvalidOperationException("Failed to encrypt data. Ensure you have proper permissions.", cryptoEx);
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Error(ex, "Unexpected error during encryption: {Message}", ex.Message);
                throw new InvalidOperationException("Encryption failed", ex);
            }
        }

        /// <summary>
        /// Decrypts a string that was encrypted using the Encrypt method
        /// </summary>
        /// <param name="textToDecrypt">Base64-encoded encrypted string</param>
        /// <returns>Decrypted plaintext string, or null if input is null/empty</returns>
        public static string Decrypt(string textToDecrypt)
        {
            try
            {
                if (string.IsNullOrEmpty(textToDecrypt))
                {
                    GlobalVars.Loggi.Warning("Decrypt called with null or empty string");
                    return string.Empty;
                }

                // Convert from Base64
                byte[] encryptedBytes = Convert.FromBase64String(textToDecrypt.Replace(" ", "+"));

                // Use Windows DPAPI for decryption
                byte[] decryptedBytes = ProtectedData.Unprotect(
                    encryptedBytes,
                    AdditionalEntropy,
                    ProtectionScope);

                // Convert back to string
                string decryptedText = Encoding.UTF8.GetString(decryptedBytes);

                GlobalVars.Loggi.Debug("Successfully decrypted data");
                return decryptedText;
            }
            catch (FormatException formatEx)
            {
                GlobalVars.Loggi.Warning(formatEx, "Invalid Base64 format during decryption, returning empty string");
                return string.Empty;
            }
            catch (CryptographicException cryptoEx)
            {
                GlobalVars.Loggi.Warning(cryptoEx, "Cryptographic error during decryption (data may be encrypted by different user/machine), returning empty string");
                return string.Empty;
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Warning(ex, "Unexpected error during decryption, returning empty string");
                return string.Empty;
            }
        }

    }
}
