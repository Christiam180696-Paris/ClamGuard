using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace ClamGuard
{
    /// <summary>
    /// Comprobación de firmas digitales Authenticode con WinVerifyTrust.
    /// </summary>
    public static class Authenticode
    {
        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
        private static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", SetLastError = false)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

        /// <summary>
        /// Devuelve 0 si la firma es válida, TRUST_E_NOSIGNATURE si el archivo no
        /// está firmado, u otro código de error.
        /// </summary>
        public static int Verify(string path)
        {
            WINTRUST_FILE_INFO file = new WINTRUST_FILE_INFO();
            file.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            file.pcwszFilePath = path;
            IntPtr filePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(file, filePtr, false);
                WINTRUST_DATA data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.dwUIChoice = WTD_UI_NONE;
                data.fdwRevocationChecks = WTD_REVOKE_NONE;
                data.dwUnionChoice = WTD_CHOICE_FILE;
                data.pFile = filePtr;
                data.dwStateAction = WTD_STATEACTION_VERIFY;
                Guid action = GenericVerifyV2;
                int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                return result;
            }
            finally
            {
                Marshal.DestroyStructure(filePtr, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(filePtr);
            }
        }

        /// <summary>
        /// Nombre del firmante (campo CN o, si no hay, el asunto completo).
        /// </summary>
        public static string SignerName(string path)
        {
            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(path);
                X509Certificate2 cert2 = new X509Certificate2(cert);
                string name = cert2.GetNameInfo(X509NameType.SimpleName, false);
                return string.IsNullOrEmpty(name) ? cert2.Subject : name;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Si el archivo está firmado, la firma debe ser válida y el firmante
        /// debe contener <paramref name="publisher"/>. Si no está firmado, se
        /// acepta (la integridad la garantiza el SHA-256) y se indica en el mensaje.
        /// </summary>
        public static bool CheckOptionalPublisher(string path, string publisher, out string message)
        {
            int code;
            try { code = Verify(path); }
            catch (Exception ex)
            {
                message = "No se pudo comprobar la firma digital (" + ex.Message + "); se confía en la huella SHA-256.";
                return true;
            }
            if (code == TRUST_E_NOSIGNATURE || code == TRUST_E_SUBJECT_FORM_UNKNOWN || code == TRUST_E_PROVIDER_UNKNOWN)
            {
                message = "El instalador no tiene firma digital Authenticode; se confía en su huella SHA-256 verificada.";
                return true;
            }
            if (code != 0)
            {
                message = "firma no válida (código 0x" + code.ToString("X8") + ")";
                return false;
            }
            string signer = SignerName(path);
            if (signer == null || signer.IndexOf(publisher, StringComparison.OrdinalIgnoreCase) < 0)
            {
                message = "firmado por «" + (signer ?? "desconocido") + "»";
                return false;
            }
            message = "Firma digital del instalador verificada: " + signer + ".";
            return true;
        }
    }
}
