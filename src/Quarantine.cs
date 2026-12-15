using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ClamGuard
{
    [DataContract]
    public sealed class QuarantineEntry
    {
        [DataMember(Order = 1)] public string Id;
        [DataMember(Order = 2)] public string OriginalPath;
        [DataMember(Order = 3)] public string ThreatName;
        [DataMember(Order = 4)] public long Size;
        [DataMember(Order = 5)] public string Sha256;
        [DataMember(Order = 6)] public string QuarantinedUtc;

        public DateTime QuarantinedLocal
        {
            get
            {
                DateTime? value = AppState.ParseUtc(QuarantinedUtc);
                return value.HasValue ? value.Value.ToLocalTime() : DateTime.MinValue;
            }
        }

        public string DateText
        {
            get { return QuarantinedLocal == DateTime.MinValue ? "-" : QuarantinedLocal.ToString("dd/MM/yyyy HH:mm"); }
        }

        public string SizeText { get { return ClamAv.FormatBytes(Size); } }
    }

    public sealed class QuarantineResult
    {
        public bool Success;
        public bool OriginalDeleted;
        public bool DeleteScheduled;
        // Se guardó la copia, pero el original sigue ahí porque está en uso.
        public bool InUse;
        public string Error = string.Empty;
        public QuarantineEntry Entry;
    }

    /// <summary>
    /// Cuarentena cifrada.
    ///
    /// Formato v2 («CGQ2»): AES-256-CBC + HMAC-SHA256 sobre IV y datos cifrados,
    /// con dos claves distintas derivadas de la clave maestra (una para cifrar y
    /// otra para autenticar). El formato v1 («CGQ1», misma clave para ambas) se
    /// sigue pudiendo leer.
    ///
    /// La clave maestra se protege con DPAPI de equipo y solo SYSTEM y
    /// Administradores pueden leer la carpeta de la cuarentena.
    /// </summary>
    public static class QuarantineStore
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ClamGuard.Quarantine.Key.v1");
        private static readonly object KeySync = new object();
        private static byte[] _key;
        private const int MagicLength = 4;
        private const int IvLength = 16;
        private const int MacLength = 32;
        private const long MaxQuarantineBytes = 1024L * 1024 * 1024;
        private const string LockName = "quarantine";
        private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(30);

        public static List<QuarantineEntry> List()
        {
            List<QuarantineEntry> result = new List<QuarantineEntry>();
            try
            {
                AppPaths.EnsureLayout();
                string[] files = Directory.GetFiles(AppPaths.QuarantineDir, "*.json");
                for (int i = 0; i < files.Length; i++)
                {
                    QuarantineEntry entry = ReadEntry(files[i]);
                    if (entry != null && File.Exists(PayloadPath(entry.Id))) result.Add(entry);
                }
                result.Sort(delegate(QuarantineEntry a, QuarantineEntry b)
                {
                    return b.QuarantinedLocal.CompareTo(a.QuarantinedLocal);
                });
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer la cuarentena: " + ex.Message);
            }
            return result;
        }

        /// <summary>
        /// La entrada más reciente de la cuarentena cuyo archivo original estaba en esa ruta
        /// (y cuya copia sigue guardada), o null.
        /// </summary>
        public static QuarantineEntry FindByOriginalPath(string originalPath)
        {
            if (string.IsNullOrEmpty(originalPath)) return null;
            try
            {
                string full = Path.GetFullPath(originalPath);
                if (!Directory.Exists(AppPaths.QuarantineDir)) return null;
                QuarantineEntry best = null;
                foreach (string file in Directory.GetFiles(AppPaths.QuarantineDir, "*.json"))
                {
                    QuarantineEntry e = ReadEntry(file);
                    if (e == null || !string.Equals(e.OriginalPath, full, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!File.Exists(PayloadPath(e.Id))) continue;
                    if (best == null || e.QuarantinedLocal > best.QuarantinedLocal) best = e;
                }
                return best;
            }
            catch
            {
                return null;
            }
        }

        private static QuarantineEntry ReadEntry(string file)
        {
            try
            {
                using (FileStream fs = File.OpenRead(file))
                {
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(QuarantineEntry));
                    QuarantineEntry entry = (QuarantineEntry)ser.ReadObject(fs);
                    if (entry == null || string.IsNullOrEmpty(entry.Id)) return null;
                    // El identificador forma parte de rutas: solo hexadecimal.
                    for (int i = 0; i < entry.Id.Length; i++)
                        if (!Uri.IsHexDigit(entry.Id[i])) return null;
                    return entry;
                }
            }
            catch
            {
                return null;
            }
        }

        public static QuarantineResult QuarantineFile(string filePath, string signature)
        {
            return QuarantineFileCore(filePath, signature, null, true);
        }

        /// <summary>
        /// Cuarentena de las vías automáticas: la nota (el corte de procesos) se añade a la
        /// acción del historial. Si el original sigue en uso no se anota nada (InUse): quien
        /// llama reintenta y lo apunta como pendiente. No anota la amenaza en el estado
        /// (RecordThreat): lo hace <see cref="ThreatActions.Apply"/> una vez, al terminar.
        /// </summary>
        public static QuarantineResult QuarantineFile(string filePath, string signature, string note)
        {
            return QuarantineFileCore(filePath, signature, note, false);
        }

        private static QuarantineResult QuarantineFileCore(string filePath, string signature, string note, bool interactive)
        {
            QuarantineResult result = new QuarantineResult();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                result.Error = "El archivo ya no existe.";
                return result;
            }
            if (AppPaths.IsUnder(filePath, AppPaths.DataDir))
            {
                result.Error = "No se puede poner en cuarentena un archivo interno de ClamGuard.";
                return result;
            }
            if (DefenderPaths.IsDefenderPath(filePath))
            {
                result.Error = "No se actúa sobre archivos de Windows Defender.";
                return result;
            }

            string payloadTemp = null;
            string payload = null;
            SafeFileHandle handle = null;
            DataLock quarantineLock = null;
            try
            {
                AppPaths.EnsureLayout();
                quarantineLock = DataLock.Acquire(LockName, LockTimeout);
                if (quarantineLock == null) { result.Error = "La cuarentena está ocupada. Inténtalo de nuevo."; return result; }

                // Se abre el archivo una sola vez, se verifica que su ruta real no
                // pase por enlaces y se cifra y borra a través del mismo handle.
                bool canDelete;
                string openError;
                int openCode;
                handle = SecureFs.OpenVerified(filePath, true, out canDelete, out openError, out openCode);
                if (handle == null)
                {
                    // Abierto en exclusiva por otro proceso: en uso.
                    result.InUse = SecureFs.IsInUseError(openCode);
                    result.Error = openError;
                    AppLog.Warn("Cuarentena rechazada para " + filePath + ": " + openError);
                    return result;
                }

                long length = SecureFs.GetLength(handle);
                if (length > MaxQuarantineBytes)
                {
                    result.Error = "El archivo es demasiado grande para la cuarentena (más de 1 GB).";
                    return result;
                }
                long free = AppPaths.GetFreeSpace(AppPaths.QuarantineDir);
                if (free > 0 && free < length + 10L * 1024 * 1024)
                {
                    result.Error = "No hay espacio suficiente en disco para la cuarentena.";
                    return result;
                }

                string id = Guid.NewGuid().ToString("N");
                payload = PayloadPath(id);
                payloadTemp = payload + ".tmp";
                string fullPath = Path.GetFullPath(filePath);

                byte[] master = GetKey();
                byte[] iv;
                byte[] hash;
                EncryptFile(handle, payloadTemp, EncryptionKey(master), out iv, out hash);
                string sha = ToHex(hash);

                // Si el mismo archivo ya estaba en cuarentena (por ejemplo, porque
                // estaba en uso y se volvió a detectar), no se guarda otra copia.
                QuarantineEntry existing = FindEntry(sha, fullPath);
                QuarantineEntry entry;
                if (existing != null)
                {
                    TryDeleteFile(payloadTemp);
                    payload = null;
                    entry = existing;
                }
                else
                {
                    WritePayload(payload, payloadTemp, iv, MacKey(master));
                    TryDeleteFile(payloadTemp);
                    entry = new QuarantineEntry();
                    entry.Id = id;
                    entry.OriginalPath = fullPath;
                    entry.ThreatName = string.IsNullOrEmpty(signature) ? "Desconocido" : signature;
                    entry.Size = length;
                    entry.Sha256 = sha;
                    entry.QuarantinedUtc = AppState.ToUtc(DateTime.UtcNow);
                    JsonStore.Save(EntryPath(id), entry);
                }

                string deleteError = "el archivo está en uso o es un vínculo físico";
                bool deleted = canDelete && SecureFs.DeleteByHandle(handle, out deleteError);
                handle.Dispose();
                handle = null;
                result.OriginalDeleted = deleted;
                result.Entry = entry;
                result.Success = deleted;
                result.InUse = !deleted;
                if (!deleted)
                    result.Error = "Se guardó una copia cifrada, pero no se pudo eliminar el original (" + deleteError +
                        "). Cierra el programa que lo usa y vuelve a intentarlo.";

                if (deleted || interactive)
                {
                    AppLog.Threat("En cuarentena: " + entry.OriginalPath + " [" + entry.ThreatName + "]");
                    // Primero el historial: el globo de la bandeja lo lee al ver la amenaza.
                    ThreatHistory.Add(entry.OriginalPath, entry.ThreatName,
                        ThreatHistory.WithNote(deleted ? "cuarentena" : "copia en cuarentena (original en uso)", note), entry.Sha256);
                    if (interactive) StateStore.RecordThreat(entry.OriginalPath, entry.ThreatName);
                }

                EnforceLimitsLocked(AppSettings.Load(), entry.Id);
                return result;
            }
            catch (Exception ex)
            {
                result.Error = "No se pudo mover a cuarentena: " + ex.Message;
                AppLog.Error(result.Error);
                try { if (payload != null && File.Exists(payload)) File.Delete(payload); } catch { }
                try { if (payloadTemp != null && File.Exists(payloadTemp)) File.Delete(payloadTemp); } catch { }
                return result;
            }
            finally
            {
                if (handle != null) handle.Dispose();
                if (quarantineLock != null) quarantineLock.Dispose();
            }
        }

        private static QuarantineEntry FindEntry(string sha, string originalPath)
        {
            try
            {
                foreach (string file in Directory.GetFiles(AppPaths.QuarantineDir, "*.json"))
                {
                    QuarantineEntry e = ReadEntry(file);
                    if (e != null && string.Equals(e.Sha256, sha, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(e.OriginalPath, originalPath, StringComparison.OrdinalIgnoreCase) &&
                        File.Exists(PayloadPath(e.Id)))
                        return e;
                }
            }
            catch
            {
            }
            return null;
        }

        /// <summary>
        /// Restaura un archivo. Mientras se escribe, todas las carpetas de la ruta
        /// de destino quedan bloqueadas para que nadie las sustituya por una unión.
        /// </summary>
        public static bool Restore(QuarantineEntry entry, bool overwrite, out string error)
        {
            return Restore(entry, overwrite, false, out error);
        }

        /// <summary>
        /// Igual que la anterior; con <paramref name="confirmedProgramFiles"/> (el usuario lo
        /// confirmó) también restaura en Archivos de programa, solo si el archivo descifrado
        /// tiene una firma Authenticode válida.
        /// </summary>
        public static bool Restore(QuarantineEntry entry, bool overwrite, bool confirmedProgramFiles, out string error)
        {
            error = string.Empty;
            if (entry == null) { error = "Entrada no válida."; return false; }
            DataLock quarantineLock = null;
            List<SafeFileHandle> chain = null;
            string temp = null;
            try
            {
                quarantineLock = DataLock.Acquire(LockName, LockTimeout);
                if (quarantineLock == null) { error = "La cuarentena está ocupada."; return false; }

                string payload = PayloadPath(entry.Id);
                if (!File.Exists(payload)) { error = "El archivo en cuarentena no existe."; return false; }

                string target = entry.OriginalPath;
                if (string.IsNullOrEmpty(target)) { error = "Ruta original desconocida."; return false; }
                target = Path.GetFullPath(target);
                string parent = Path.GetDirectoryName(target);
                if (string.IsNullOrEmpty(parent)) { error = "Ruta de destino no válida."; return false; }
                bool programFiles = SecureFs.IsProgramFilesLocation(target);
                if (programFiles ? !confirmedProgramFiles : SecureFs.IsProtectedSystemLocation(target))
                {
                    error = "Por seguridad no se restauran archivos en carpetas del sistema, Archivos de programa, " +
                        "ProgramData, carpetas de inicio ni en la carpeta de ClamGuard. Restáuralo manualmente si estás seguro.";
                    return false;
                }
                Directory.CreateDirectory(parent);

                string chainError;
                chain = SecureFs.LockDirectoryChain(parent, out chainError);
                if (chain == null)
                {
                    error = "No se restaura: " + chainError;
                    return false;
                }
                if (File.Exists(target) && !overwrite)
                {
                    error = "Ya existe un archivo en la ruta original.";
                    return false;
                }

                temp = target + ".clamguard-restore-" + Guid.NewGuid().ToString("N");
                string computedHash = DecryptFile(payload, temp, GetKey());
                if (!string.Equals(computedHash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    error = "La verificación de integridad del archivo falló.";
                    return false;
                }
                string tempError;
                if (!SecureFs.IsFileAt(temp, out tempError))
                {
                    error = "No se restaura: " + tempError;
                    return false;
                }
                if (programFiles && !ProcessTerminator.HasValidSignature(temp))
                {
                    error = "No se restaura en Archivos de programa: el archivo no tiene una firma digital válida.";
                    AppLog.Warn(error + " " + target);
                    return false;
                }

                if (File.Exists(target))
                {
                    try { File.Delete(target); }
                    catch (Exception ex) { error = "No se pudo sobrescribir el destino: " + ex.Message; return false; }
                }
                File.Move(temp, target);
                temp = null;

                TryDeleteFile(payload);
                TryDeleteFile(EntryPath(entry.Id));
                AppLog.Ok("Restaurado desde cuarentena: " + target);
                ThreatHistory.Add(target, entry.ThreatName, "restaurado", entry.Sha256);
                return true;
            }
            catch (CryptographicException)
            {
                error = "No se pudo descifrar el archivo: la clave de la cuarentena no coincide.";
                AppLog.Error(error);
                return false;
            }
            catch (Exception ex)
            {
                error = "No se pudo restaurar: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
            finally
            {
                if (temp != null) { try { if (File.Exists(temp)) File.Delete(temp); } catch { } }
                SecureFs.ReleaseAll(chain);
                if (quarantineLock != null) quarantineLock.Dispose();
            }
        }

        public static bool DeleteEntry(QuarantineEntry entry, out string error)
        {
            error = string.Empty;
            if (entry == null) { error = "Entrada no válida."; return false; }
            using (DataLock quarantineLock = DataLock.Acquire(LockName, LockTimeout))
            {
                if (quarantineLock == null) { error = "La cuarentena está ocupada."; return false; }
                TryDeleteFile(PayloadPath(entry.Id));
                TryDeleteFile(EntryPath(entry.Id));
                AppLog.Ok("Eliminado de cuarentena: " + entry.OriginalPath);
                return true;
            }
        }

        /// <summary>
        /// Aplica la caducidad y el espacio máximo de la cuarentena: se borran las
        /// entradas más antiguas. Se llama tras cada cuarentena y desde el servicio.
        /// </summary>
        public static void EnforceLimits(AppSettings settings)
        {
            using (DataLock quarantineLock = DataLock.Acquire(LockName, LockTimeout))
            {
                if (quarantineLock == null) return;
                EnforceLimitsLocked(settings, null);
            }
        }

        private static void EnforceLimitsLocked(AppSettings settings, string keepId)
        {
            try
            {
                if (settings == null) return;
                List<QuarantineEntry> entries = List();
                entries.Sort(delegate(QuarantineEntry a, QuarantineEntry b) { return a.QuarantinedLocal.CompareTo(b.QuarantinedLocal); });
                long limit = (long)settings.QuarantineMaxTotalMB * 1024 * 1024;
                long total = 0;
                foreach (QuarantineEntry e in entries)
                {
                    try { total += new FileInfo(PayloadPath(e.Id)).Length; } catch { }
                }
                foreach (QuarantineEntry e in entries)
                {
                    if (e.Id == keepId) continue;
                    bool expired = settings.QuarantineMaxDays > 0 &&
                        e.QuarantinedLocal != DateTime.MinValue &&
                        DateTime.Now - e.QuarantinedLocal > TimeSpan.FromDays(settings.QuarantineMaxDays);
                    if (!expired && total <= limit) continue;
                    long size = 0;
                    try { size = new FileInfo(PayloadPath(e.Id)).Length; } catch { }
                    TryDeleteFile(PayloadPath(e.Id));
                    TryDeleteFile(EntryPath(e.Id));
                    total -= size;
                    string reason = expired ? "caducada" : "espacio máximo superado";
                    AppLog.Info("Cuarentena: se elimina la entrada " + e.OriginalPath + " (" + reason + ").");
                    ThreatHistory.Add(e.OriginalPath, e.ThreatName, "eliminada de la cuarentena (" + reason + ")", e.Sha256);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudieron aplicar los límites de la cuarentena: " + ex.Message);
            }
        }

        public static bool DeleteFilePermanently(string path, string signature, out bool scheduled, out string error)
        {
            // Nunca se programa un borrado al reiniciar: se haría por ruta, y una unión de
            // carpetas puesta antes del arranque lo desviaría a otro archivo (como SYSTEM).
            scheduled = false;
            bool inUse;
            return DeleteFilePermanently(path, signature, null, out inUse, out error);
        }

        /// <summary>
        /// Borrado de las vías automáticas: la nota se añade a la acción del historial. Si el
        /// archivo está en uso (también abierto en exclusiva) devuelve false con
        /// <paramref name="inUse"/>; quien llama lo apunta como pendiente.
        /// </summary>
        public static bool DeleteFilePermanently(string path, string signature, string note, out bool inUse, out string error)
        {
            inUse = false;
            error = string.Empty;
            try
            {
                if (!File.Exists(path))
                {
                    error = "El archivo ya no existe.";
                    return false;
                }
                if (AppPaths.IsUnder(path, AppPaths.DataDir))
                {
                    error = "No se elimina un archivo interno de ClamGuard.";
                    return false;
                }
                if (DefenderPaths.IsDefenderPath(path))
                {
                    error = "No se actúa sobre archivos de Windows Defender.";
                    return false;
                }
                bool canDelete;
                int openCode;
                using (SafeFileHandle handle = SecureFs.OpenVerified(path, true, out canDelete, out error, out openCode))
                {
                    if (handle == null)
                    {
                        inUse = SecureFs.IsInUseError(openCode);
                        return false;
                    }
                    if (!canDelete)
                    {
                        error = "No se pudo eliminar el archivo (está en uso o es un vínculo físico).";
                        inUse = true;
                        return false;
                    }
                    string hash = HashHandle(handle);
                    string deleteError;
                    if (!SecureFs.DeleteByHandle(handle, out deleteError))
                    {
                        error = "No se pudo eliminar el archivo: " + deleteError;
                        inUse = true;
                        return false;
                    }
                    AppLog.Ok("Archivo eliminado: " + path);
                    ThreatHistory.Add(path, signature ?? string.Empty, ThreatHistory.WithNote("eliminado", note), hash);
                }
                return true;
            }
            catch (Exception ex)
            {
                error = "No se pudo eliminar: " + ex.Message;
                return false;
            }
        }

        private static string HashHandle(SafeFileHandle handle)
        {
            try
            {
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = SecureFs.Read(handle, buffer)) > 0) sha.TransformBlock(buffer, 0, read, null, 0);
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    return ToHex(sha.Hash);
                }
            }
            catch
            {
                return string.Empty;
            }
        }

        private static string PayloadPath(string id) { return Path.Combine(AppPaths.QuarantineDir, id + ".qtn"); }
        private static string EntryPath(string id) { return Path.Combine(AppPaths.QuarantineDir, id + ".json"); }

        private static void TryDeleteFile(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        // ------------------------------------------------------------------
        // Claves
        // ------------------------------------------------------------------

        private static byte[] GetKey()
        {
            lock (KeySync)
            {
                if (_key != null) return _key;
                string keyPath = Path.Combine(AppPaths.QuarantineDir, "quarantine.key");
                if (File.Exists(keyPath))
                {
                    try
                    {
                        byte[] protectedBytes = File.ReadAllBytes(keyPath);
                        byte[] key = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.LocalMachine);
                        if (key != null && key.Length == 32)
                        {
                            _key = key;
                            return _key;
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Error("No se pudo leer la clave de la cuarentena: " + ex.Message);
                    }
                    // No se sobrescribe: se guarda aparte por si se puede recuperar
                    // y las entradas antiguas no se pierden para siempre.
                    string backup = keyPath + ".unreadable-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");
                    try { File.Move(keyPath, backup); } catch { }
                    AppLog.Error("Se crea una clave nueva de cuarentena; la anterior se conserva en " + backup + ".");
                }

                byte[] fresh = new byte[32];
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                    rng.GetBytes(fresh);
                byte[] protectedKey = ProtectedData.Protect(fresh, Entropy, DataProtectionScope.LocalMachine);
                File.WriteAllBytes(keyPath, protectedKey);
                _key = fresh;
                return fresh;
            }
        }

        private static byte[] Derive(byte[] master, string purpose)
        {
            using (HMACSHA256 hmac = new HMACSHA256(master))
                return hmac.ComputeHash(Encoding.ASCII.GetBytes("ClamGuard.Quarantine." + purpose));
        }

        private static byte[] EncryptionKey(byte[] master) { return Derive(master, "Encryption.v2"); }
        private static byte[] MacKey(byte[] master) { return Derive(master, "Authentication.v2"); }

        // ------------------------------------------------------------------
        // Cifrado
        // ------------------------------------------------------------------

        private static void EncryptFile(SafeFileHandle source, string destination, byte[] key, out byte[] iv, out byte[] hash)
        {
            iv = new byte[IvLength];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(iv);

            using (Aes aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                aes.IV = iv;

                using (SHA256 sha = SHA256.Create())
                using (FileStream output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None))
                using (CryptoStream crypto = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    // Se lee con ReadFile sobre el handle verificado (sin FileStream,
                    // que cerraría el handle al terminar y no se podría borrar después).
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = SecureFs.Read(source, buffer)) > 0)
                    {
                        sha.TransformBlock(buffer, 0, read, null, 0);
                        crypto.Write(buffer, 0, read);
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    hash = sha.Hash;
                }
            }
        }

        private static void WritePayload(string payload, string encryptedTemp, byte[] iv, byte[] macKey)
        {
            using (FileStream output = new FileStream(payload, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(new byte[] { (byte)'C', (byte)'G', (byte)'Q', (byte)'2' }, 0, MagicLength);
                output.Write(iv, 0, iv.Length);
                byte[] mac = ComputeMac(encryptedTemp, iv, macKey);
                output.Write(mac, 0, mac.Length);
                using (FileStream encrypted = File.OpenRead(encryptedTemp))
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = encrypted.Read(buffer, 0, buffer.Length)) > 0)
                        output.Write(buffer, 0, read);
                }
            }
        }

        private static byte[] ComputeMac(string encryptedFile, byte[] iv, byte[] key)
        {
            using (HMACSHA256 hmac = new HMACSHA256(key))
            {
                hmac.TransformBlock(iv, 0, iv.Length, null, 0);
                using (FileStream input = File.OpenRead(encryptedFile))
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                        hmac.TransformBlock(buffer, 0, read, null, 0);
                }
                hmac.TransformFinalBlock(new byte[0], 0, 0);
                return hmac.Hash;
            }
        }

        private static string DecryptFile(string payload, string destination, byte[] master)
        {
            using (FileStream input = new FileStream(payload, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] header = new byte[MagicLength + IvLength + MacLength];
                if (input.Length < header.Length) throw new InvalidDataException("Archivo de cuarentena truncado.");
                int readHeader = input.Read(header, 0, header.Length);
                if (readHeader != header.Length || header[0] != 'C' || header[1] != 'G' || header[2] != 'Q' ||
                    (header[3] != '1' && header[3] != '2'))
                    throw new InvalidDataException("Formato de cuarentena desconocido.");

                bool v2 = header[3] == '2';
                byte[] encKey = v2 ? EncryptionKey(master) : master;
                byte[] macKey = v2 ? MacKey(master) : master;

                byte[] iv = new byte[IvLength];
                byte[] expectedMac = new byte[MacLength];
                Array.Copy(header, MagicLength, iv, 0, IvLength);
                Array.Copy(header, MagicLength + IvLength, expectedMac, 0, MacLength);

                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    hmac.TransformBlock(iv, 0, iv.Length, null, 0);
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                        hmac.TransformBlock(buffer, 0, read, null, 0);
                    hmac.TransformFinalBlock(new byte[0], 0, 0);
                    if (!FixedTimeEquals(hmac.Hash, expectedMac))
                        throw new CryptographicException("La firma de integridad de la cuarentena no coincide.");
                }

                input.Position = header.Length;
                using (Aes aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    using (ICryptoTransform decryptor = aes.CreateDecryptor(encKey, iv))
                    using (SHA256 sha = SHA256.Create())
                    using (CryptoStream crypto = new CryptoStream(input, decryptor, CryptoStreamMode.Read))
                    using (FileStream output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] buffer = new byte[65536];
                        int read;
                        while ((read = crypto.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            sha.TransformBlock(buffer, 0, read, null, 0);
                            output.Write(buffer, 0, read);
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        return ToHex(sha.Hash);
                    }
                }
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }
    }

    /// <summary>
    /// Archivos que el usuario ha marcado como seguros (falsos positivos), por
    /// su SHA-256. ClamGuard no actúa sobre ellos aunque el motor los detecte.
    /// </summary>
    public static class AllowList
    {
        private static readonly object Sync = new object();

        public static HashSet<string> Load()
        {
            HashSet<string> result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                if (!File.Exists(AppPaths.AllowListFile)) return result;
                foreach (string line in File.ReadAllLines(AppPaths.AllowListFile))
                {
                    string value = line.Trim();
                    int space = value.IndexOf(' ');
                    if (space > 0) value = value.Substring(0, space);
                    if (IsSha256(value)) result.Add(value.ToLowerInvariant());
                }
            }
            catch
            {
            }
            return result;
        }

        public static bool IsSha256(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length != 64) return false;
            for (int i = 0; i < value.Length; i++) if (!Uri.IsHexDigit(value[i])) return false;
            return true;
        }

        public static void Add(string sha256, string note)
        {
            if (!IsSha256(sha256)) return;
            lock (Sync)
            {
                if (Load().Contains(sha256)) return;
                AppPaths.EnsureLayout();
                string comment = (note ?? string.Empty).Replace("\r", " ").Replace("\n", " ");
                File.AppendAllText(AppPaths.AllowListFile, sha256.ToLowerInvariant() + " " + comment + "\r\n", new UTF8Encoding(false));
            }
            AppLog.Info("Añadido a la lista de permitidos: " + sha256 + " " + note);
        }

        public static void Remove(string sha256)
        {
            lock (Sync)
            {
                if (!File.Exists(AppPaths.AllowListFile)) return;
                List<string> kept = new List<string>();
                foreach (string line in File.ReadAllLines(AppPaths.AllowListFile))
                    if (!line.Trim().StartsWith(sha256, StringComparison.OrdinalIgnoreCase)) kept.Add(line);
                File.WriteAllLines(AppPaths.AllowListFile, kept.ToArray(), new UTF8Encoding(false));
            }
        }

        /// <summary>
        /// Comprueba si el archivo está permitido. Solo calcula el hash si la
        /// lista no está vacía.
        /// </summary>
        public static bool IsAllowed(string path, out string sha256)
        {
            sha256 = string.Empty;
            HashSet<string> allowed = Load();
            if (allowed.Count == 0) return false;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 sha = SHA256.Create())
                    sha256 = QuarantineStore.ToHex(sha.ComputeHash(fs));
                return allowed.Contains(sha256);
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>Un archivo que no se pudo poner en cuarentena porque estaba en uso.</summary>
    [DataContract]
    public sealed class PendingItem
    {
        [DataMember(Order = 1)] public string Path;
        [DataMember(Order = 2)] public string Signature;
        [DataMember(Order = 3)] public string AddedUtc;
        // Acción elegida por el usuario (ActionDelete o ActionQuarantine). Null en lo
        // automático y en los archivos antiguos: se sigue la política de los ajustes.
        [DataMember(Order = 4, EmitDefaultValue = false)] public string Action;
        // El usuario confirmó la acción (Cuarentena o Borrar en el análisis manual): el
        // reintento corta también una heurística o PUA firmada.
        [DataMember(Order = 5, EmitDefaultValue = false)] public bool UserConfirmed;

        public const string ActionDelete = "delete";
        public const string ActionQuarantine = "quarantine";
    }

    /// <summary>
    /// Cuarentena pendiente (pending-quarantine.json en la carpeta de datos, escritura
    /// atómica): archivos detectados que siguen en uso tras cortar y reintentar, por
    /// ejemplo una DLL cargada en un proceso protegido. El servicio los reintenta al
    /// arrancar y cada 10 min.
    /// </summary>
    public static class PendingQuarantine
    {
        private static readonly object Sync = new object();
        private const string LockName = "pending-quarantine";
        private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);

        public static string FilePath
        {
            get { return System.IO.Path.Combine(AppPaths.DataDir, "pending-quarantine.json"); }
        }

        /// <summary>Apunta el archivo (una sola vez por ruta), sin acción elegida.</summary>
        public static void Add(string path, string signature)
        {
            Add(path, signature, null, false);
        }

        /// <summary>
        /// Apunta el archivo (una sola vez por ruta) con la acción que eligió el usuario. Un
        /// aviso posterior sin acción no borra la elección ya guardada.
        /// </summary>
        public static void Add(string path, string signature, string action, bool userConfirmed)
        {
            if (string.IsNullOrEmpty(path)) return;
            string full;
            try { full = System.IO.Path.GetFullPath(path); }
            catch { return; }
            lock (Sync)
            {
                DataLock fileLock = DataLock.Acquire(LockName, LockTimeout);
                try
                {
                    List<PendingItem> items = Read();
                    foreach (PendingItem item in items)
                    {
                        if (string.Equals(item.Path, full, StringComparison.OrdinalIgnoreCase))
                        {
                            item.Signature = signature;
                            if (action != null)
                            {
                                item.Action = action;
                                item.UserConfirmed = userConfirmed;
                            }
                            JsonStore.Save(FilePath, items);
                            return;
                        }
                    }
                    PendingItem added = new PendingItem();
                    added.Path = full;
                    added.Signature = signature;
                    added.AddedUtc = AppState.ToUtc(DateTime.UtcNow);
                    added.Action = action;
                    added.UserConfirmed = action != null && userConfirmed;
                    items.Add(added);
                    JsonStore.Save(FilePath, items);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo guardar la cuarentena pendiente: " + ex.Message);
                }
                finally
                {
                    if (fileLock != null) fileLock.Dispose();
                }
            }
        }

        public static IList<PendingItem> Load()
        {
            lock (Sync) return Read();
        }

        /// <summary>
        /// Reintenta cada archivo con <paramref name="quarantine"/> (ruta, firma; true si ya
        /// está resuelto). Lo que ya no existe sale sin reintentar. Devuelve cuántos quedan.
        /// </summary>
        public static int RetryAll(Func<string, string, bool> quarantine)
        {
            if (quarantine == null) return RetryAll((Func<PendingItem, bool>)null);
            return RetryAll(delegate (PendingItem item) { return quarantine(item.Path, item.Signature); });
        }

        /// <summary>
        /// Igual que la anterior, con la entrada completa (acción elegida y confirmación).
        /// </summary>
        public static int RetryAll(Func<PendingItem, bool> retry)
        {
            lock (Sync)
            {
                List<PendingItem> items = Read();
                if (items.Count == 0) return 0;
                List<PendingItem> left = new List<PendingItem>();
                foreach (PendingItem item in items)
                {
                    bool done;
                    try
                    {
                        done = !File.Exists(item.Path) || (retry != null && retry(item));
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Cuarentena pendiente: no se pudo reintentar " + item.Path + ": " + ex.Message);
                        done = false;
                    }
                    if (!done) left.Add(item);
                }
                // Se vuelve a leer dentro del candado: lo apuntado mientras se reintentaba se conserva.
                DataLock fileLock = DataLock.Acquire(LockName, LockTimeout);
                try
                {
                    List<PendingItem> current = Read();
                    List<PendingItem> result = new List<PendingItem>(left);
                    foreach (PendingItem item in current)
                    {
                        bool known = false;
                        foreach (PendingItem old in items)
                            if (string.Equals(old.Path, item.Path, StringComparison.OrdinalIgnoreCase)) known = true;
                        if (!known) result.Add(item);
                    }
                    JsonStore.Save(FilePath, result);
                    return result.Count;
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo guardar la cuarentena pendiente: " + ex.Message);
                    return left.Count;
                }
                finally
                {
                    if (fileLock != null) fileLock.Dispose();
                }
            }
        }

        private static List<PendingItem> Read()
        {
            List<PendingItem> result = new List<PendingItem>();
            try
            {
                string file = FilePath;
                if (!File.Exists(file)) return result;
                using (FileStream fs = File.OpenRead(file))
                {
                    if (fs.Length == 0) return result;
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(List<PendingItem>));
                    List<PendingItem> items = ser.ReadObject(fs) as List<PendingItem>;
                    if (items == null) return result;
                    foreach (PendingItem item in items)
                        if (item != null && !string.IsNullOrEmpty(item.Path)) result.Add(item);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer la cuarentena pendiente: " + ex.Message);
            }
            return result;
        }
    }
}
