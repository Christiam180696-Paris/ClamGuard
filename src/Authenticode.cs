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

        // --- Firmas por catálogo -----------------------------------------------------------

        private const uint WTD_CHOICE_CATALOG = 2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public string pcwszCatalogFilePath;
            public string pcwszMemberTag;
            public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, IntPtr pgSubsystem, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem,
            string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        /// <summary>
        /// Comprueba la firma incrustada y, si no la hay, la de un catálogo del sistema (así
        /// se firman muchos binarios de Windows). Devuelve 0 si es válida y, en
        /// <paramref name="signer"/>, el firmante del archivo o del catálogo.
        /// </summary>
        public static int VerifyWithCatalog(string path, out string signer)
        {
            signer = null;
            int code = Verify(path);
            if (code == 0)
            {
                signer = SignerName(path);
                return 0;
            }
            if (code != TRUST_E_NOSIGNATURE && code != TRUST_E_SUBJECT_FORM_UNKNOWN && code != TRUST_E_PROVIDER_UNKNOWN)
                return code;
            // Catálogos con SHA-256 (Windows 8 y posteriores) y, si no, con SHA-1.
            string[] algorithms = { "SHA256", null };
            for (int i = 0; i < algorithms.Length; i++)
            {
                string catalog;
                int catalogCode = VerifyCatalog(path, algorithms[i], out catalog);
                if (catalogCode == 0)
                {
                    signer = SignerName(catalog);
                    return 0;
                }
            }
            return code;
        }

        private static int VerifyCatalog(string path, string algorithm, out string catalogPath)
        {
            catalogPath = null;
            IntPtr admin = IntPtr.Zero;
            IntPtr catInfo = IntPtr.Zero;
            try
            {
                bool acquired = algorithm == null
                    ? CryptCATAdminAcquireContext(out admin, IntPtr.Zero, 0)
                    : CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0);
                if (!acquired) return TRUST_E_NOSIGNATURE;

                byte[] hash = new byte[64];
                uint size = (uint)hash.Length;
                using (System.IO.FileStream fs = new System.IO.FileStream(path, System.IO.FileMode.Open,
                    System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete))
                {
                    IntPtr handle = fs.SafeFileHandle.DangerousGetHandle();
                    bool hashed = algorithm == null
                        ? CryptCATAdminCalcHashFromFileHandle(handle, ref size, hash, 0)
                        : CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0);
                    if (!hashed || size == 0 || size > hash.Length) return TRUST_E_NOSIGNATURE;
                }

                catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero) return TRUST_E_NOSIGNATURE;
                CATALOG_INFO info = new CATALOG_INFO();
                info.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
                if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0)) return TRUST_E_NOSIGNATURE;

                System.Text.StringBuilder tag = new System.Text.StringBuilder();
                for (int i = 0; i < size; i++) tag.Append(hash[i].ToString("X2"));

                IntPtr hashPtr = Marshal.AllocHGlobal((int)size);
                WINTRUST_CATALOG_INFO cat = new WINTRUST_CATALOG_INFO();
                cat.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
                cat.pcwszCatalogFilePath = info.wszCatalogFile;
                cat.pcwszMemberTag = tag.ToString();
                cat.pcwszMemberFilePath = path;
                cat.pbCalculatedFileHash = hashPtr;
                cat.cbCalculatedFileHash = size;
                cat.hCatAdmin = admin;
                IntPtr catPtr = IntPtr.Zero;
                bool marshaled = false;
                try
                {
                    catPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                    Marshal.Copy(hash, 0, hashPtr, (int)size);
                    Marshal.StructureToPtr(cat, catPtr, false);
                    marshaled = true;
                    WINTRUST_DATA data = new WINTRUST_DATA();
                    data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                    data.dwUIChoice = WTD_UI_NONE;
                    data.fdwRevocationChecks = WTD_REVOKE_NONE;
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.pFile = catPtr;
                    data.dwStateAction = WTD_STATEACTION_VERIFY;
                    Guid action = GenericVerifyV2;
                    int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                    if (result == 0) catalogPath = info.wszCatalogFile;
                    return result;
                }
                finally
                {
                    if (marshaled) Marshal.DestroyStructure(catPtr, typeof(WINTRUST_CATALOG_INFO));
                    if (catPtr != IntPtr.Zero) Marshal.FreeHGlobal(catPtr);
                    Marshal.FreeHGlobal(hashPtr);
                }
            }
            catch
            {
                return TRUST_E_NOSIGNATURE;
            }
            finally
            {
                if (catInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                if (admin != IntPtr.Zero) CryptCATAdminReleaseContext(admin, 0);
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
