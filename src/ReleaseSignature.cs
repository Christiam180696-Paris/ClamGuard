using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace ClamGuard
{
    /// <summary>
    /// Firma de las versiones publicadas. ClamGuard solo se autoinstala una
    /// versión nueva si su SHA256SUMS.txt viene firmado (SHA256SUMS.txt.sig) con
    /// la clave privada del responsable de las versiones (tools\sign-release.ps1).
    /// Así no basta con poder subir archivos a GitHub para instalar algo en los
    /// equipos: haría falta también esa clave, que nunca sale del equipo de quien
    /// publica.
    /// </summary>
    public static class ReleaseSignature
    {
        /// <summary>
        /// Clave pública RSA 3072 (tools\new-release-key.ps1). Al pasar estos
        /// cambios al repositorio original hay que poner aquí la de su responsable.
        /// </summary>
        public const string PublicKeyXml =
            "<RSAKeyValue><Modulus>xYbxJnY7w2/akyrPvLlU4G+TWpxojQSFKV2VNwiULrl1Zua4RGV6XYBmqXCDN1KtJlUXmTgFHCs7WJOSIhhIq2ly/RAKRxH3aSFVCr+xumMB1TVOzlciWtJ2wr2TC2CHAQ/rcC6VPLree0XFZc2UosJuCoPTDQX4Zcp/o3S5SXt4waH+J2ljjJKPmiUVVbSkDk2l5w8h7zm9ni0gYYWbGmcJOJC85DCXm2fsMB1UOfJMBLzTGHpG1btNd3vDkIWsb6q9mR1iONuAPOibE8tdcYTSCRuE22JaeAwGKwq+y2n28mHOlXHDiwcEXdet/7Rr35+GPhRiI0gEYKuKclIV5gb4wAq1uYF432uB4IuHWFPRh3qTHLZoGlKOJY3/BC+whe6iLRBslYWPi5TSRIsUilWxP7h13UAe4v6apAbfqK9LgBsqlpYEx3cFpyUprx8fyTtYoBiT2gHBctA6kGRPxAUDL01fKwx/VaffBmE9glXmNjQf6cfG8AzAT2r3EMDl</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";

        /// <summary>Comprueba la firma (Base64, RSA PKCS#1 v1.5 con SHA-256).</summary>
        public static bool Verify(byte[] data, string signatureBase64)
        {
            return Verify(data, signatureBase64, PublicKeyXml);
        }

        public static bool Verify(byte[] data, string signatureBase64, string publicKeyXml)
        {
            if (data == null || string.IsNullOrEmpty(signatureBase64) || string.IsNullOrEmpty(publicKeyXml)) return false;
            try
            {
                byte[] signature = Convert.FromBase64String(signatureBase64.Trim());
                CspParameters csp = new CspParameters(24); // PROV_RSA_AES: admite SHA-256
                csp.Flags = CspProviderFlags.CreateEphemeralKey;
                using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(csp))
                {
                    rsa.PersistKeyInCsp = false;
                    rsa.FromXmlString(publicKeyXml);
                    return rsa.VerifyData(data, "SHA256", signature);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Lee un SHA256SUMS.txt ("hash  nombre" por línea). Devuelve nombre → hash
        /// en minúsculas; ignora líneas mal formadas.
        /// </summary>
        public static Dictionary<string, string> ParseSums(string text)
        {
            Dictionary<string, string> sums = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(text)) return sums;
            HashSet<string> conflicts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in text.Replace("\r", string.Empty).Split('\n'))
            {
                string line = raw.Trim();
                int space = line.IndexOf(' ');
                if (space != 64) continue;
                string hash = line.Substring(0, 64).ToLowerInvariant();
                bool hex = true;
                foreach (char c in hash)
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { hex = false; break; }
                if (!hex) continue;
                string name = line.Substring(space).Trim().TrimStart('*');
                if (name.Length == 0 || name.IndexOfAny(new char[] { '\\', '/' }) >= 0) continue;
                // Un nombre repetido con huellas distintas es ambiguo: no vale ninguna.
                string previous;
                if (sums.TryGetValue(name, out previous) && previous != hash) conflicts.Add(name);
                sums[name] = hash;
            }
            foreach (string name in conflicts) sums.Remove(name);
            return sums;
        }
    }
}
