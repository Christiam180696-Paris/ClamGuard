using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClamGuard
{
    /// <summary>
    /// Utilidades de seguridad del sistema de archivos:
    /// - Endurece los permisos de la carpeta de datos (solo SYSTEM y Administradores escriben).
    /// - Comprueba que una carpeta de ejecutables no sea modificable por usuarios sin privilegios.
    /// - Abre, borra y verifica archivos por identificador (handle) para evitar ataques
    ///   con uniones (junctions) o enlaces simbólicos entre la comprobación y la acción.
    /// </summary>
    public static class SecureFs
    {
        private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        private static readonly object Sync = new object();
        private static bool _dataHardened;
        private static readonly Dictionary<string, KeyValuePair<DateTime, bool>> TrustCache =
            new Dictionary<string, KeyValuePair<DateTime, bool>>(StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<string> WarnedUntrusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static SecurityIdentifier SystemSid { get { return new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null); } }
        private static SecurityIdentifier AdminsSid { get { return new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null); } }
        private static SecurityIdentifier UsersSid { get { return new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null); } }

        // ------------------------------------------------------------------
        // Permisos de la carpeta de datos
        // ------------------------------------------------------------------

        /// <summary>
        /// Prepara la carpeta de datos antes de usarla. Solo SYSTEM y
        /// Administradores tienen acceso (los usuarios normales ni siquiera leen:
        /// los registros contienen rutas de todos los usuarios).
        ///
        /// C:\ProgramData permite a cualquier usuario crear carpetas, así que un
        /// usuario sin privilegios podía crear la carpeta de ClamGuard (o alguna
        /// subcarpeta) antes que el programa y seguir controlándola. Por eso:
        /// - Si la carpeta raíz es un enlace o su propietario no es SYSTEM,
        ///   Administradores o TrustedInstaller, se aparta y se crea una nueva.
        /// - Dentro, se eliminan los enlaces y uniones, se apartan los elementos
        ///   cuyo propietario no es de confianza y se restablecen los permisos
        ///   heredados del resto.
        /// Solo se ejecuta una vez por proceso y solo con privilegios.
        /// </summary>
        public static void HardenDataDirectory()
        {
            lock (Sync)
            {
                if (_dataHardened) return;
                _dataHardened = true;
            }
            if (!Elevation.IsElevated) return;

            string root = AppPaths.DataDir;
            if (!IsOwnDataDirectory(root))
            {
                AppLog.Warn("La carpeta de datos " + root + " no parece propia de ClamGuard; no se cambian sus permisos.");
                return;
            }

            try
            {
                Privileges.Enable("SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege");
                EnsureTrustedRoot(root);
                ApplyProtectedAcl(root);
                SanitizeTree(root, root);
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudieron reforzar los permisos de " + root + ": " + ex.Message);
            }
        }

        private static DirectorySecurity ProtectedSecurity()
        {
            DirectorySecurity dacl = new DirectorySecurity();
            dacl.SetAccessRuleProtection(true, false);
            InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            dacl.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit,
                PropagationFlags.None, AccessControlType.Allow));
            dacl.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, inherit,
                PropagationFlags.None, AccessControlType.Allow));
            dacl.SetOwner(AdminsSid);
            return dacl;
        }

        /// <summary>
        /// Garantiza que la carpeta raíz existe, no es un enlace y la creó un
        /// administrador. Si no, la aparta (sin tocar su contenido ni sus
        /// permisos) y crea una nueva con permisos seguros desde el principio.
        /// </summary>
        private static void EnsureTrustedRoot(string root)
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                DirectoryInfo info = new DirectoryInfo(root);
                if (!info.Exists)
                {
                    Directory.CreateDirectory(root, ProtectedSecurity());
                    continue;
                }
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    AppLog.Warn("La carpeta de datos era un enlace; se elimina el enlace y se crea una carpeta nueva.");
                    Directory.Delete(root, false);
                    continue;
                }
                if (HasTrustedOwner(info)) return;

                string aside = UniqueAsidePath(root);
                AppLog.Error("La carpeta de datos " + root + " la creó un usuario sin privilegios; se aparta a " +
                    aside + " y se crea una nueva.");
                Directory.Move(root, aside);
            }
            if (!HasTrustedOwner(new DirectoryInfo(root)))
                throw new UnauthorizedAccessException("No se pudo crear una carpeta de datos segura en " + root + ".");
        }

        private static string UniqueAsidePath(string root)
        {
            return root.TrimEnd('\\') + ".untrusted-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" +
                Guid.NewGuid().ToString("N").Substring(0, 8);
        }

        private static bool HasTrustedOwner(FileSystemInfo info)
        {
            try
            {
                FileSystemSecurity security = info is DirectoryInfo
                    ? (FileSystemSecurity)((DirectoryInfo)info).GetAccessControl(AccessControlSections.Owner)
                    : ((FileInfo)info).GetAccessControl(AccessControlSections.Owner);
                SecurityIdentifier owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return owner != null && IsTrustedPrincipal(owner);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Recorre la carpeta de arriba abajo: elimina enlaces, aparta lo que no
        /// creó un administrador y deja el resto heredando los permisos de la raíz.
        /// </summary>
        private static void SanitizeTree(string root, string dir)
        {
            FileSystemInfo[] entries;
            try { entries = new DirectoryInfo(dir).GetFileSystemInfos(); }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo revisar " + dir + ": " + ex.Message);
                return;
            }

            string aside = null;
            for (int i = 0; i < entries.Length; i++)
            {
                FileSystemInfo entry = entries[i];
                try
                {
                    bool isDir = (entry.Attributes & FileAttributes.Directory) != 0;
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        AppLog.Warn("Se elimina un enlace dentro de la carpeta de datos: " + entry.FullName);
                        if (isDir) Directory.Delete(entry.FullName, false);
                        else File.Delete(entry.FullName);
                        continue;
                    }
                    if (!HasTrustedOwner(entry))
                    {
                        if (aside == null)
                        {
                            aside = UniqueAsidePath(root);
                            Directory.CreateDirectory(aside, ProtectedSecurity());
                        }
                        string target = Path.Combine(aside, entry.Name + "-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                        AppLog.Error("Elemento creado por un usuario sin privilegios en la carpeta de datos; se aparta: " +
                            entry.FullName + " -> " + target);
                        if (isDir) Directory.Move(entry.FullName, target);
                        else File.Move(entry.FullName, target);
                        continue;
                    }
                    ResetToInherited(entry, isDir);
                    if (isDir) SanitizeTree(root, entry.FullName);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo sanear " + entry.FullName + ": " + ex.Message);
                }
            }
        }

        /// <summary>
        /// Quita los permisos explícitos para que el elemento herede solo los de
        /// la carpeta raíz (SYSTEM y Administradores).
        /// </summary>
        private static void ResetToInherited(FileSystemInfo entry, bool isDir)
        {
            FileSystemSecurity current = isDir
                ? (FileSystemSecurity)((DirectoryInfo)entry).GetAccessControl(AccessControlSections.Access)
                : ((FileInfo)entry).GetAccessControl(AccessControlSections.Access);
            bool hasExplicit = current.AreAccessRulesProtected;
            foreach (FileSystemAccessRule rule in current.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                // Los permisos que ClamGuard da al motor (LocalService) se respetan.
                SecurityIdentifier sid = rule.IdentityReference as SecurityIdentifier;
                if (sid != null && sid.IsWellKnown(WellKnownSidType.LocalServiceSid)) continue;
                hasExplicit = true;
            }
            if (!hasExplicit) return;

            if (isDir)
            {
                DirectorySecurity clean = new DirectorySecurity();
                clean.SetAccessRuleProtection(false, false);
                Directory.SetAccessControl(entry.FullName, clean);
            }
            else
            {
                FileSecurity clean = new FileSecurity();
                clean.SetAccessRuleProtection(false, false);
                File.SetAccessControl(entry.FullName, clean);
            }
        }

        /// <summary>
        /// Evita reescribir permisos de una carpeta ajena si CLAMGUARD_DATA apunta
        /// a una ubicación de usuario por error.
        /// </summary>
        public static bool IsOwnDataDirectory(string root)
        {
            if (string.IsNullOrEmpty(root)) return false;
            try
            {
                string full = Path.GetFullPath(root).TrimEnd('\\');
                if (full.Length <= 3) return false;
                string name = Path.GetFileName(full);
                if (name.IndexOf(AppPaths.ProductName, StringComparison.OrdinalIgnoreCase) < 0) return false;
                string[] forbidden = new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
                };
                for (int i = 0; i < forbidden.Length; i++)
                {
                    if (string.IsNullOrEmpty(forbidden[i])) continue;
                    if (string.Equals(full, forbidden[i].TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return false;
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void ApplyProtectedAcl(string dir)
        {
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);

            DirectorySecurity dacl = new DirectorySecurity();
            dacl.SetAccessRuleProtection(true, false);
            InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            dacl.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit,
                PropagationFlags.None, AccessControlType.Allow));
            dacl.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, inherit,
                PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dir, dacl);

            try
            {
                DirectorySecurity owner = new DirectorySecurity();
                owner.SetOwner(AdminsSid);
                Directory.SetAccessControl(dir, owner);
            }
            catch
            {
                // Cambiar el propietario no es imprescindible si la DACL ya está protegida.
            }
        }

        // ------------------------------------------------------------------
        // Carpetas de ejecutables de confianza
        // ------------------------------------------------------------------

        /// <summary>
        /// Indica si una carpeta (y los ejecutables indicados dentro de ella)
        /// solo puede modificarla SYSTEM, Administradores o TrustedInstaller.
        /// Evita ejecutar con privilegios un clamd.exe o freshclam.exe colocado
        /// por un usuario sin permisos de administrador.
        /// </summary>
        public static bool IsTrustedExecutableDirectory(string dir, params string[] executables)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            string key = dir + "|" + string.Join("|", executables ?? new string[0]);
            lock (Sync)
            {
                KeyValuePair<DateTime, bool> cached;
                if (TrustCache.TryGetValue(key, out cached) && DateTime.UtcNow - cached.Key < TimeSpan.FromSeconds(60))
                    return cached.Value;
            }

            string reason;
            bool trusted = CheckTrusted(dir, executables, out reason);
            lock (Sync)
            {
                TrustCache[key] = new KeyValuePair<DateTime, bool>(DateTime.UtcNow, trusted);
                if (!trusted && WarnedUntrusted.Add(dir))
                    AppLog.Warn("Se ignora la carpeta de ClamAV " + dir + " porque no es segura: " + reason);
            }
            return trusted;
        }

        public static string DescribeTrust(string dir, params string[] executables)
        {
            string reason;
            return CheckTrusted(dir, executables, out reason) ? "segura" : reason;
        }

        private static bool CheckTrusted(string dir, string[] executables, out string reason)
        {
            reason = string.Empty;
            try
            {
                DirectoryInfo info = new DirectoryInfo(dir);
                if (!info.Exists) { reason = "no existe"; return false; }
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0) { reason = "es un enlace"; return false; }
                if (info.FullName.StartsWith(@"\\", StringComparison.Ordinal)) { reason = "es una ruta de red"; return false; }

                FileSystemSecurity security = info.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                if (!IsSecure(security, true, out reason)) { reason = "la carpeta " + reason; return false; }

                // Además de los ejecutables, las DLL de la carpeta: clamd las carga.
                List<string> files = new List<string>();
                if (executables != null)
                {
                    for (int i = 0; i < executables.Length; i++) files.Add(Path.Combine(dir, executables[i]));
                }
                try { files.AddRange(Directory.GetFiles(dir, "*.dll")); } catch { }
                for (int i = 0; i < files.Count; i++)
                {
                    if (!File.Exists(files[i])) continue;
                    FileInfo fi = new FileInfo(files[i]);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) { reason = fi.Name + " es un enlace"; return false; }
                    FileSystemSecurity fileSec = fi.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                    if (!IsSecure(fileSec, false, out reason)) { reason = fi.Name + ": " + reason; return false; }
                }

                // Ninguna carpeta superior debe permitir a un usuario sin
                // privilegios renombrar o sustituir la carpeta de ClamAV.
                DirectoryInfo parent = info.Parent;
                while (parent != null)
                {
                    if ((parent.Attributes & FileAttributes.ReparsePoint) != 0) { reason = "la carpeta superior " + parent.FullName + " es un enlace"; return false; }
                    FileSystemSecurity parentSec = parent.GetAccessControl(AccessControlSections.Access);
                    if (!AncestorIsSecure(parentSec, out reason)) { reason = "la carpeta superior " + parent.FullName + " " + reason; return false; }
                    parent = parent.Parent;
                }
                return true;
            }
            catch (Exception ex)
            {
                reason = "no se pudieron leer los permisos (" + ex.Message + ")";
                return false;
            }
        }

        /// <summary>
        /// En una carpeta superior basta con que nadie sin privilegios pueda borrar
        /// o renombrar su contenido ni cambiar sus permisos o su propietario.
        /// </summary>
        private static bool AncestorIsSecure(FileSystemSecurity security, out string reason)
        {
            reason = string.Empty;
            const int dangerous =
                (int)FileSystemRights.DeleteSubdirectoriesAndFiles |
                (int)FileSystemRights.ChangePermissions |
                (int)FileSystemRights.TakeOwnership;
            const int genericAll = 0x10000000;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                int rights = (int)rule.FileSystemRights;
                if ((rights & (dangerous | genericAll)) == 0) continue;
                SecurityIdentifier sid = rule.IdentityReference as SecurityIdentifier;
                if (sid != null && IsTrustedPrincipal(sid)) continue;
                reason = "permite modificar su contenido a " + Describe(sid);
                return false;
            }
            return true;
        }

        private static bool IsSecure(FileSystemSecurity security, bool isDirectory, out string reason)
        {
            reason = string.Empty;
            SecurityIdentifier owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null || !IsTrustedPrincipal(owner))
            {
                reason = "tiene un propietario sin privilegios (" + Describe(owner) + ")";
                return false;
            }

            const int dangerous =
                (int)FileSystemRights.WriteData |
                (int)FileSystemRights.AppendData |
                (int)FileSystemRights.WriteExtendedAttributes |
                (int)FileSystemRights.WriteAttributes |
                (int)FileSystemRights.Delete |
                (int)FileSystemRights.DeleteSubdirectoriesAndFiles |
                (int)FileSystemRights.ChangePermissions |
                (int)FileSystemRights.TakeOwnership;
            const int genericWrite = 0x40000000;
            const int genericAll = 0x10000000;

            AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if (isDirectory && (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                int rights = (int)rule.FileSystemRights;
                if ((rights & (dangerous | genericWrite | genericAll)) == 0) continue;
                SecurityIdentifier sid = rule.IdentityReference as SecurityIdentifier;
                if (sid != null && IsTrustedPrincipal(sid)) continue;
                reason = "permite escribir a " + Describe(sid);
                return false;
            }
            return true;
        }

        private static bool IsTrustedPrincipal(SecurityIdentifier sid)
        {
            if (sid == null) return false;
            if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
            if (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return true;
            if (sid.IsWellKnown(WellKnownSidType.CreatorOwnerSid)) return true;
            if (string.Equals(sid.Value, TrustedInstallerSid, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static string Describe(SecurityIdentifier sid)
        {
            if (sid == null) return "desconocido";
            try { return sid.Translate(typeof(NTAccount)).Value; }
            catch { return sid.Value; }
        }

        // ------------------------------------------------------------------
        // Operaciones por identificador (handle) resistentes a enlaces
        // ------------------------------------------------------------------

        private const uint GENERIC_READ = 0x80000000;
        private const uint DELETE = 0x00010000;
        private const uint FILE_READ_ATTRIBUTES = 0x80;
        private const uint FILE_SHARE_ALL = 0x7;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const int FileDispositionInfo = 4;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string fileName, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetLongPathNameW(string shortPath, StringBuilder longPath, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref byte info, uint size);

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out BY_HANDLE_FILE_INFORMATION info);

        /// <summary>
        /// Abre un archivo para lectura (y borrado si es posible) comprobando que
        /// la ruta real coincide con la esperada: si alguna carpeta intermedia es
        /// una unión o un enlace, o el propio archivo es un enlace, se rechaza.
        /// </summary>
        public static SafeFileHandle OpenVerified(string path, bool wantDelete, out bool hasDelete, out string error)
        {
            int win32Error;
            return OpenVerified(path, wantDelete, out hasDelete, out error, out win32Error);
        }

        /// <summary>Uso compartido o bloqueo (ERROR_SHARING_VIOLATION 32, ERROR_LOCK_VIOLATION 33).</summary>
        public static bool IsInUseError(int win32Error)
        {
            return win32Error == 32 || win32Error == 33;
        }

        /// <summary>
        /// Como <see cref="OpenVerified(string, bool, out bool, out string)"/>, y además el
        /// código de Win32 si no se pudo abrir (0 si el fallo es otro).
        /// </summary>
        public static SafeFileHandle OpenVerified(string path, bool wantDelete, out bool hasDelete, out string error, out int win32Error)
        {
            hasDelete = false;
            error = string.Empty;
            win32Error = 0;
            string expected = ExpectedPath(path);
            if (expected == null) { error = "Ruta no válida."; return null; }

            SafeFileHandle handle = null;
            if (wantDelete)
            {
                handle = CreateFileW(@"\\?\" + expected, GENERIC_READ | DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL,
                    IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                if (handle.IsInvalid) { handle.Dispose(); handle = null; }
                else hasDelete = true;
            }
            if (handle == null)
            {
                handle = CreateFileW(@"\\?\" + expected, GENERIC_READ | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL,
                    IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                if (handle.IsInvalid)
                {
                    int code = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    win32Error = code;
                    error = new Win32Exception(code).Message;
                    return null;
                }
            }

            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
            {
                handle.Dispose();
                error = "No se pudo leer la información del archivo.";
                return null;
            }
            if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
            {
                if (IsLinkReparse(handle))
                {
                    handle.Dispose();
                    error = "El archivo es un enlace simbólico o una unión; se omite por seguridad.";
                    return null;
                }
                // Otros puntos de análisis (por ejemplo, archivos de OneDrive) no
                // redirigen a otra ruta: se abre el contenido real y se comprueba
                // igualmente la ruta final más abajo.
                handle.Dispose();
                handle = CreateFileW(@"\\?\" + expected, GENERIC_READ | FILE_READ_ATTRIBUTES | (hasDelete ? DELETE : 0),
                    FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (handle.IsInvalid)
                {
                    int code = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    error = new Win32Exception(code).Message;
                    return null;
                }
                if (!GetFileInformationByHandle(handle, out info))
                {
                    handle.Dispose();
                    error = "No se pudo leer la información del archivo.";
                    return null;
                }
            }
            if ((info.FileAttributes & (uint)FileAttributes.Directory) != 0)
            {
                handle.Dispose();
                error = "La ruta es una carpeta.";
                return null;
            }
            if (info.NumberOfLinks > 1)
            {
                // Un vínculo físico podría apuntar a un archivo del sistema.
                hasDelete = false;
            }

            string final = FinalPath(handle);
            if (final == null || !string.Equals(final, expected, StringComparison.OrdinalIgnoreCase))
            {
                handle.Dispose();
                error = "La ruta real del archivo (" + (final ?? "?") + ") no coincide con la esperada; " +
                    "puede haber un enlace o una unión de carpetas. Se omite por seguridad.";
                return null;
            }
            return handle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_ATTRIBUTE_TAG_INFO
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out FILE_ATTRIBUTE_TAG_INFO info, uint size);

        private const uint IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003;
        private const uint IO_REPARSE_TAG_SYMLINK = 0xA000000C;
        private const uint IO_REPARSE_TAG_LX_SYMLINK = 0xA000001D;

        /// <summary>
        /// Indica si el punto de análisis abierto es un enlace (unión, enlace
        /// simbólico). Si no se puede saber, se trata como enlace.
        /// </summary>
        private static bool IsLinkReparse(SafeFileHandle handle)
        {
            FILE_ATTRIBUTE_TAG_INFO tag;
            if (!GetFileInformationByHandleEx(handle, 9, out tag, (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO))))
                return true;
            if ((tag.FileAttributes & (uint)FileAttributes.ReparsePoint) == 0) return false;
            return tag.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT || tag.ReparseTag == IO_REPARSE_TAG_SYMLINK ||
                tag.ReparseTag == IO_REPARSE_TAG_LX_SYMLINK;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(SafeFileHandle file, byte[] buffer, int toRead, out int read, IntPtr overlapped);

        /// <summary>
        /// Lee el siguiente bloque del archivo. Devuelve 0 al final.
        /// </summary>
        public static int Read(SafeFileHandle handle, byte[] buffer)
        {
            int read;
            if (!ReadFile(handle, buffer, buffer.Length, out read, IntPtr.Zero))
                throw new IOException("No se pudo leer el archivo: " + new Win32Exception(Marshal.GetLastWin32Error()).Message);
            return read;
        }

        /// <summary>
        /// Marca para borrar el mismo archivo que se abrió y verificó.
        /// </summary>
        public static bool DeleteByHandle(SafeFileHandle handle, out string error)
        {
            error = string.Empty;
            if (handle == null || handle.IsInvalid) { error = "Identificador no válido."; return false; }
            byte deleteFile = 1;
            if (SetFileInformationByHandle(handle, FileDispositionInfo, ref deleteFile, 1)) return true;
            error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }

        /// <summary>
        /// Comprueba que la carpeta real coincide con la esperada (sin uniones ni enlaces).
        /// </summary>
        public static bool IsDirectoryPathGenuine(string dir, out string error)
        {
            error = string.Empty;
            string expected = ExpectedPath(dir);
            if (expected == null) { error = "Ruta no válida."; return false; }
            using (SafeFileHandle handle = CreateFileW(@"\\?\" + expected, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL,
                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                    return false;
                }
                string final = FinalPath(handle);
                if (final == null || !string.Equals(final.TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                {
                    error = "La carpeta " + dir + " es o contiene un enlace (ruta real: " + (final ?? "?") + ").";
                    return false;
                }
                return true;
            }
        }

        private static string ExpectedPath(string path)
        {
            try
            {
                string full = Path.GetFullPath(path);
                if (full.StartsWith(@"\\", StringComparison.Ordinal)) return null;
                StringBuilder sb = new StringBuilder(32768);
                uint len = GetLongPathNameW(@"\\?\" + full, sb, (uint)sb.Capacity);
                if (len > 0 && len < sb.Capacity) full = StripPrefix(sb.ToString());
                return full;
            }
            catch
            {
                return null;
            }
        }

        private static string FinalPath(SafeFileHandle handle)
        {
            StringBuilder sb = new StringBuilder(32768);
            uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
            if (len == 0 || len >= sb.Capacity) return null;
            return StripPrefix(sb.ToString());
        }

        private static string StripPrefix(string path)
        {
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path.Substring(8);
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path.Substring(4);
            return path;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileSizeEx(SafeFileHandle file, out long size);

        /// <summary>Tamaño del archivo abierto (no de la ruta, que podría cambiar).</summary>
        public static long GetLength(SafeFileHandle handle)
        {
            long size;
            if (!GetFileSizeEx(handle, out size)) throw new IOException(new Win32Exception(Marshal.GetLastWin32Error()).Message);
            return size;
        }

        private const uint FILE_SHARE_READ_WRITE = 0x3;

        /// <summary>
        /// Abre cada carpeta de la ruta (desde la raíz hasta <paramref name="dir"/>)
        /// sin permitir que se borren ni se renombren mientras los identificadores
        /// estén abiertos, y comprueba que la ruta real es la esperada. Así nadie
        /// puede sustituir una carpeta por una unión durante la operación.
        /// </summary>
        public static List<SafeFileHandle> LockDirectoryChain(string dir, out string error)
        {
            error = string.Empty;
            List<SafeFileHandle> handles = new List<SafeFileHandle>();
            string expected = ExpectedPath(dir);
            if (expected == null) { error = "Ruta no válida."; return null; }
            try
            {
                List<string> chain = new List<string>();
                string current = expected.TrimEnd('\\');
                while (!string.IsNullOrEmpty(current))
                {
                    string withSlash = current.Length == 2 ? current + "\\" : current;
                    chain.Insert(0, withSlash);
                    string parent = Path.GetDirectoryName(withSlash);
                    if (string.IsNullOrEmpty(parent)) break;
                    current = parent.TrimEnd('\\');
                }
                for (int i = 0; i < chain.Count; i++)
                {
                    SafeFileHandle h = CreateFileW(@"\\?\" + chain[i], FILE_READ_ATTRIBUTES, FILE_SHARE_READ_WRITE,
                        IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                    if (h.IsInvalid)
                    {
                        error = "No se pudo bloquear " + chain[i] + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message;
                        h.Dispose();
                        ReleaseAll(handles);
                        return null;
                    }
                    handles.Add(h);
                    if (i > 0 && IsLinkReparse(h))
                    {
                        error = "La carpeta " + chain[i] + " es un enlace o una unión.";
                        ReleaseAll(handles);
                        return null;
                    }
                }
                string final = FinalPath(handles[handles.Count - 1]);
                if (final == null || !string.Equals(final.TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                {
                    error = "La carpeta " + dir + " no es la esperada (ruta real: " + (final ?? "?") + ").";
                    ReleaseAll(handles);
                    return null;
                }
                return handles;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                ReleaseAll(handles);
                return null;
            }
        }

        public static void ReleaseAll(List<SafeFileHandle> handles)
        {
            if (handles == null) return;
            for (int i = 0; i < handles.Count; i++) { try { handles[i].Dispose(); } catch { } }
            handles.Clear();
        }

        /// <summary>Comprueba que un archivo recién creado es un archivo normal en la ruta esperada.</summary>
        public static bool IsFileAt(string path, out string error)
        {
            error = string.Empty;
            string expected = ExpectedPath(path);
            if (expected == null) { error = "Ruta no válida."; return false; }
            using (SafeFileHandle h = CreateFileW(@"\\?\" + expected, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero,
                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero))
            {
                if (h.IsInvalid) { error = new Win32Exception(Marshal.GetLastWin32Error()).Message; return false; }
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info) || (info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                    info.NumberOfLinks > 1)
                {
                    error = "El archivo es un enlace.";
                    return false;
                }
                string final = FinalPath(h);
                if (final == null || !string.Equals(final, expected, StringComparison.OrdinalIgnoreCase))
                {
                    error = "El archivo no está en la ruta esperada.";
                    return false;
                }
                return true;
            }
        }

        /// <summary>
        /// Carpetas en las que nunca se restaura un archivo desde la cuarentena.
        /// </summary>
        /// <summary>Carpetas de Archivos de programa (sustituible en las pruebas).</summary>
        public static string[] ProgramFilesRoots = new string[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };

        /// <summary>
        /// Archivos de programa, salvo las carpetas de ClamGuard y ClamAV: aquí se puede
        /// restaurar un archivo con firma válida si el usuario lo confirma.
        /// </summary>
        public static bool IsProgramFilesLocation(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            bool inside = false;
            foreach (string root in ProgramFilesRoots)
            {
                if (string.IsNullOrEmpty(root)) continue;
                if (AppPaths.IsUnder(path, Path.Combine(root, "ClamAV"))) return false;
                if (AppPaths.IsUnder(path, root)) inside = true;
            }
            return inside && !AppPaths.IsUnder(path, Deployment.InstallDir) && !AppPaths.IsUnder(path, AppPaths.DataDir);
        }

        public static bool IsProtectedSystemLocation(string path)
        {
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                AppPaths.DataDir
            };
            for (int i = 0; i < roots.Length; i++)
            {
                if (!string.IsNullOrEmpty(roots[i]) && AppPaths.IsUnder(path, roots[i])) return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Verifica que el proceso que escucha en el puerto local de clamd es el
    /// clamd.exe de la instalación de confianza de ClamAV, y no otro programa
    /// que se haya adelantado a ocupar el puerto.
    /// </summary>
    public static class ClamdTrust
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        private static readonly object Sync = new object();
        private static DateTime _checkedUtc = DateTime.MinValue;
        private static int _checkedPort;
        private static bool _lastResult;
        private static string _lastProblem = string.Empty;
        private static string _lastLoggedProblem = string.Empty;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int ipVersion,
            int tableClass, uint reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder name, ref int size);

        public static string LastProblem { get { lock (Sync) { return _lastProblem; } } }

        /// <summary>
        /// Devuelve true si todos los procesos que escuchan en el puerto son el
        /// clamd.exe de confianza. El resultado se guarda unos segundos.
        /// </summary>
        public static bool IsTrusted(int port)
        {
            lock (Sync)
            {
                if (_checkedPort == port && DateTime.UtcNow - _checkedUtc < TimeSpan.FromSeconds(5))
                    return _lastResult;
            }

            string problem;
            bool ok = Check(port, out problem);
            lock (Sync)
            {
                _checkedPort = port;
                _checkedUtc = DateTime.UtcNow;
                _lastResult = ok;
                _lastProblem = problem;
                if (!ok && !string.Equals(problem, _lastLoggedProblem, StringComparison.Ordinal))
                {
                    _lastLoggedProblem = problem;
                    AppLog.Error("Puerto de clamd no fiable: " + problem);
                }
                if (ok) _lastLoggedProblem = string.Empty;
            }
            return ok;
        }

        public static void Invalidate()
        {
            lock (Sync) { _checkedUtc = DateTime.MinValue; }
        }

        private static bool Check(int port, out string problem)
        {
            problem = string.Empty;
            string dir;
            try
            {
                dir = AppPaths.FindClamAvDirectory(AppSettings.Load().ClamAvDirectory);
            }
            catch
            {
                dir = null;
            }
            if (dir == null)
            {
                problem = "no hay una instalación de ClamAV de confianza";
                return false;
            }
            string expected = Path.Combine(dir, "clamd.exe");

            List<int> pids = ListenerPids(port);
            if (pids == null)
            {
                problem = "no se pudo consultar la tabla de conexiones";
                return false;
            }
            if (pids.Count == 0)
            {
                problem = "nadie escucha en el puerto " + port;
                return false;
            }
            for (int i = 0; i < pids.Count; i++)
            {
                string image = ProcessImage(pids[i]);
                if (image == null || !string.Equals(Path.GetFullPath(image), Path.GetFullPath(expected), StringComparison.OrdinalIgnoreCase))
                {
                    problem = "el puerto " + port + " lo ocupa otro programa (PID " + pids[i] + ", " +
                        (image ?? "ruta desconocida") + ")";
                    return false;
                }
            }
            return true;
        }

        private static List<int> ListenerPids(int port)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                size += 4096;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint result = GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
                    if (result == 122) continue; // ERROR_INSUFFICIENT_BUFFER
                    if (result != 0) return null;
                    int count = Marshal.ReadInt32(buffer);
                    List<int> pids = new List<int>();
                    IntPtr row = IntPtr.Add(buffer, 4);
                    for (int i = 0; i < count; i++)
                    {
                        // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
                        uint localAddr = (uint)Marshal.ReadInt32(row, 4);
                        uint rawPort = (uint)Marshal.ReadInt32(row, 8);
                        int localPort = (int)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
                        int pid = Marshal.ReadInt32(row, 20);
                        // 0.0.0.0 o 127.0.0.1 (0x0100007F en orden de red)
                        if (localPort == port && (localAddr == 0 || localAddr == 0x0100007F))
                        {
                            if (!pids.Contains(pid)) pids.Add(pid);
                        }
                        row = IntPtr.Add(row, 24);
                    }
                    return pids;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            return null;
        }

        private static string ProcessImage(int pid)
        {
            IntPtr process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (process == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (!QueryFullProcessImageNameW(process, 0, sb, ref size)) return null;
                return sb.ToString(0, size);
            }
            finally
            {
                CloseHandle(process);
            }
        }
    }
}
