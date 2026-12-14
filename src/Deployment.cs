using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using Microsoft.Win32;

namespace ClamGuard
{
    /// <summary>
    /// Instala ClamGuard.exe en «Archivos de programa\ClamGuard».
    ///
    /// El servicio residente se ejecuta como LocalSystem. Si su ejecutable
    /// estuviera en una carpeta del usuario (Descargas, Escritorio…), cualquier
    /// programa sin privilegios de ese usuario podría sustituirlo y obtener
    /// privilegios de sistema en el siguiente arranque del servicio. Por eso el
    /// servicio, el menú contextual y el registro de desinstalación apuntan
    /// siempre a la copia de Archivos de programa, que solo pueden modificar los
    /// administradores.
    /// </summary>
    public static class Deployment
    {
        public const string ExeName = "ClamGuard.exe";

        public static string InstallDir
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), AppPaths.ProductName);
            }
        }

        public static string InstalledExe { get { return Path.Combine(InstallDir, ExeName); } }

        public static bool IsRunningInstalled
        {
            get { return SamePath(AppPaths.ExePath, InstalledExe); }
        }

        public static bool IsTestBuild
        {
            get
            {
                string exe = AppPaths.ExePath;
                return string.IsNullOrEmpty(exe) ||
                    Path.GetFileName(exe).IndexOf(".Test", StringComparison.OrdinalIgnoreCase) >= 0;
            }
        }

        /// <summary>
        /// Ejecutable al que deben apuntar el servicio, el menú contextual y el
        /// registro de desinstalación: la copia instalada si existe y es segura.
        /// </summary>
        public static string PreferredExe
        {
            get
            {
                // Solo la copia de Archivos de programa: registrar en todo el equipo
                // un ejecutable de Descargas permitiría a cualquier programa del
                // usuario sustituirlo y que se ejecutara con privilegios.
                if (File.Exists(InstalledExe) && SecureFs.IsTrustedExecutableDirectory(InstallDir, ExeName))
                    return InstalledExe;
                return null;
            }
        }

        /// <summary>
        /// Copia el ejecutable actual a Archivos de programa (si no está ya, o si
        /// la copia instalada es más antigua) y devuelve su ruta.
        /// </summary>
        public static bool Deploy(out string installedExe, out string error)
        {
            installedExe = null;
            error = string.Empty;
            try
            {
                if (!Elevation.IsElevated)
                {
                    error = "Se necesitan permisos de administrador para instalar ClamGuard en Archivos de programa.";
                    return false;
                }
                if (IsTestBuild)
                {
                    error = "La compilación de prueba no se instala en Archivos de programa.";
                    return false;
                }
                if (IsRunningInstalled)
                {
                    installedExe = InstalledExe;
                    return true;
                }

                string source = AppPaths.ExePath;
                Directory.CreateDirectory(InstallDir);
                if (!SecureFs.IsTrustedExecutableDirectory(InstallDir))
                {
                    error = "La carpeta " + InstallDir + " no es segura: " + SecureFs.DescribeTrust(InstallDir);
                    return false;
                }
                CleanupOldCopies();

                if (File.Exists(InstalledExe))
                {
                    string installedHash = ClamInstaller.ComputeSha256(InstalledExe);
                    string sourceHash = ClamInstaller.ComputeSha256(source);
                    if (string.Equals(installedHash, sourceHash, StringComparison.OrdinalIgnoreCase))
                    {
                        installedExe = InstalledExe;
                        return true;
                    }
                    Version installedVersion = FileVersionOf(InstalledExe);
                    Version currentVersion = CurrentVersion();
                    if (installedVersion != null && currentVersion != null && installedVersion > currentVersion)
                    {
                        AppLog.Info("Se conserva la versión instalada (" + installedVersion +
                            "), más reciente que la que se está ejecutando (" + currentVersion + ").");
                        installedExe = InstalledExe;
                        return true;
                    }
                }

                bool replacing = File.Exists(InstalledExe);
                CopyIntoPlace(source);
                installedExe = InstalledExe;
                AppLog.Ok("ClamGuard instalado en " + InstallDir + ".");
                CreateStartMenuShortcut(InstalledExe);
                // El servicio en marcha sigue ejecutando la copia anterior (renombrada a
                // .old-…) hasta que se reinicia. Nunca lanza: Deploy ya ha terminado.
                ResidentRefresh.AfterDeploy(replacing);
                return true;
            }
            catch (Exception ex)
            {
                error = "No se pudo instalar ClamGuard en Archivos de programa: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
        }

        /// <summary>
        /// Copia en un archivo temporal, comprueba el hash y lo coloca. Si el
        /// ejecutable instalado está en uso (el servicio lo está ejecutando), se
        /// renombra primero: Windows permite renombrar un ejecutable en uso.
        /// </summary>
        private static void CopyIntoPlace(string source)
        {
            CopyIntoPlace(source, null, null);
        }

        /// <summary>
        /// Con expectedSha256, lo leído debe coincidir con esa huella (la firmada):
        /// así no importa si el archivo de origen cambió tras verificarlo. Con
        /// expectedVersion, la copia ya colocada se valida otra vez antes de usarla.
        /// </summary>
        private static void CopyIntoPlace(string source, string expectedSha256, string expectedVersion)
        {
            string staging = InstalledExe + ".new";
            if (File.Exists(staging)) File.Delete(staging);
            // El original se abre sin permitir escrituras, borrados ni cambios de
            // nombre mientras se copia, y el hash se calcula sobre lo leído.
            string sourceHash;
            using (FileStream input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (FileStream output = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] buffer = new byte[65536];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.TransformBlock(buffer, 0, read, null, 0);
                    output.Write(buffer, 0, read);
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                sourceHash = QuarantineStore.ToHex(sha.Hash);
            }
            if (!string.Equals(ClamInstaller.ComputeSha256(staging), sourceHash, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(staging);
                throw new IOException("La copia del ejecutable no coincide con el original.");
            }
            if (expectedSha256 != null && !string.Equals(sourceHash, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(staging);
                throw new IOException("El ejecutable preparado no coincide con la huella firmada.");
            }
            string validationError;
            if (expectedVersion != null && !UpdateChecker.ValidateStagedExe(staging, expectedVersion, out validationError))
            {
                File.Delete(staging);
                throw new IOException(validationError);
            }

            if (File.Exists(InstalledExe))
            {
                try
                {
                    File.Delete(InstalledExe);
                }
                catch (Exception)
                {
                    string old = InstalledExe + ".old-" + Guid.NewGuid().ToString("N");
                    File.Move(InstalledExe, old);
                }
            }
            File.Move(staging, InstalledExe);
        }

        /// <summary>Versión de la copia instalada en Archivos de programa, o null.</summary>
        public static Version InstalledVersion()
        {
            return File.Exists(InstalledExe) ? FileVersionOf(InstalledExe) : null;
        }

        /// <summary>
        /// Instala en Archivos de programa una versión nueva ya verificada
        /// (UpdateChecker.StageSignedUpdate). El servicio y la tarea de inicio
        /// apuntan a esa ruta, así que la siguiente ejecución ya es la nueva.
        /// </summary>
        public static bool InstallUpdate(string stagedExe, string expectedSha256, string expectedVersion, out string error)
        {
            error = string.Empty;
            try
            {
                if (!Elevation.IsElevated)
                {
                    error = "Se necesitan permisos de administrador para actualizar ClamGuard.";
                    return false;
                }
                if (IsTestBuild)
                {
                    error = "La compilación de prueba no se actualiza.";
                    return false;
                }
                Directory.CreateDirectory(InstallDir);
                if (!SecureFs.IsTrustedExecutableDirectory(InstallDir))
                {
                    error = "La carpeta " + InstallDir + " no es segura: " + SecureFs.DescribeTrust(InstallDir);
                    return false;
                }
                if (string.IsNullOrEmpty(expectedSha256) || string.IsNullOrEmpty(expectedVersion))
                {
                    error = "Falta la huella firmada de la actualización.";
                    return false;
                }
                CleanupOldCopies();
                CopyIntoPlace(stagedExe, expectedSha256, expectedVersion);
                try { File.Delete(stagedExe); } catch { }
                CreateStartMenuShortcut(InstalledExe);
                AppLog.Ok("ClamGuard actualizado en " + InstallDir + ".");
                return true;
            }
            catch (Exception ex)
            {
                error = "No se pudo instalar la actualización: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
        }

        private static void CleanupOldCopies()
        {
            try
            {
                string[] files = Directory.GetFiles(InstallDir, ExeName + ".old-*");
                for (int i = 0; i < files.Length; i++)
                {
                    try { File.Delete(files[i]); } catch { }
                }
                // XML de la tarea de inicio que quedó si el proceso murió al registrarla.
                foreach (string xml in Directory.GetFiles(InstallDir, "tray-task-*.xml"))
                {
                    try { File.Delete(xml); } catch { }
                }
            }
            catch
            {
            }
        }

        public static Version CurrentVersion()
        {
            try { return new Version(AppPaths.ProductVersion + ".0"); }
            catch { return null; }
        }

        private static Version FileVersionOf(string path)
        {
            try
            {
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                return new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
            }
            catch
            {
                return null;
            }
        }

        // ------------------------------------------------------------------
        // Servicio residente
        // ------------------------------------------------------------------

        public static string ServiceImagePath()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + AppPaths.ServiceName))
                {
                    return key == null ? null : key.GetValue("ImagePath") as string;
                }
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Extrae la ruta del ejecutable de un ImagePath como
        /// "\"C:\ruta\ClamGuard.exe\" --service".
        /// </summary>
        public static string ExeFromImagePath(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return null;
            string value = imagePath.Trim();
            if (value.StartsWith("\""))
            {
                int end = value.IndexOf('"', 1);
                return end > 1 ? value.Substring(1, end - 1) : null;
            }
            int exe = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            return exe > 0 ? value.Substring(0, exe + 4) : value;
        }

        public static string ServiceBinPathArgument(string exe)
        {
            return "\"\\\"" + exe + "\\\" --service\"";
        }

        /// <summary>
        /// Si el servicio ya instalado apunta a una copia fuera de Archivos de
        /// programa (versiones anteriores), instala el programa y corrige el
        /// servicio. Devuelve true si no había nada que corregir o se corrigió.
        /// </summary>
        public static bool SecureExistingService(Action<LogLevel, string> log)
        {
            if (!ResidentService.IsInstalled()) return true;
            string current = ExeFromImagePath(ServiceImagePath());
            if (current != null && SamePath(current, InstalledExe) && File.Exists(InstalledExe)) return true;

            string exe;
            string error;
            if (!Deploy(out exe, out error))
            {
                Emit(log, LogLevel.Warn, "El servicio residente se ejecuta desde " + (current ?? "?") +
                    ", una carpeta que no es segura. " + error);
                return false;
            }

            bool wasRunning = ResidentService.IsRunning();
            string output;
            string scError;
            int code = Proc.RunHidden(ScExePath(), "config " + AppPaths.ServiceName + " binPath= " + ServiceBinPathArgument(exe),
                30000, out output, out scError);
            if (code != 0)
            {
                Emit(log, LogLevel.Error, "No se pudo actualizar la ruta del servicio residente (sc=" + code + "). " +
                    (scError + " " + output).Trim());
                return false;
            }
            Emit(log, LogLevel.Ok, "El servicio residente ahora se ejecuta desde " + exe + ".");
            if (wasRunning)
            {
                string restartError;
                if (!ResidentService.Restart(out restartError))
                    Emit(log, LogLevel.Warn, "Reinicia el residente para usar la nueva ruta: " + restartError);
            }
            return true;
        }

        /// <summary>
        /// Tareas de arranque de la interfaz: corregir un servicio antiguo,
        /// mantener actualizada la copia instalada y refrescar el registro de
        /// desinstalación y el menú contextual con la ruta correcta.
        /// </summary>
        public static void OnGuiStartup(AppSettings settings, Action<LogLevel, string> log)
        {
            if (!Elevation.IsElevated || IsTestBuild) return;
            try
            {
                SecureExistingService(log);
                if (!IsRunningInstalled)
                {
                    // Instala (o actualiza, si esta versión es más nueva) la copia de
                    // Archivos de programa, a la que apuntan el servicio, el menú
                    // contextual y el registro de desinstalación.
                    string exe;
                    string error;
                    if (!Deploy(out exe, out error)) Emit(log, LogLevel.Warn, error);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Comprobación de la instalación: " + ex.Message);
            }
            EnsureTrayAtLogon(log);
            try { Uninstaller.Register(); }
            catch (Exception ex) { AppLog.Warn("Registro de desinstalación: " + ex.Message); }
            try { ExplorerMenu.Refresh(settings); }
            catch (Exception ex) { AppLog.Warn("Menú contextual: " + ex.Message); }
        }

        private static string ScExePath()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "sc.exe");
        }

        // ------------------------------------------------------------------
        // Arranque con Windows (icono de la bandeja al iniciar sesión)
        // ------------------------------------------------------------------

        // Nombre de las versiones anteriores: una sola tarea para todo el equipo.
        private const string LegacyTrayTaskName = "ClamGuard Bandeja";
        private const string TrayTaskPrefix = "ClamGuard Bandeja (";

        /// <summary>Una tarea por usuario: si no, el último que abre ClamGuard pisa al anterior.</summary>
        public static string TrayTaskNameFor(string sid)
        {
            return TrayTaskPrefix + sid + ")";
        }

        /// <summary>
        /// ClamGuard arranca siempre con Windows: en cada apertura se vuelve a
        /// registrar la tarea de inicio de sesión del usuario actual apuntando al
        /// mismo ejecutable instalado (con --tray), por si se borró o cambió la ruta.
        /// </summary>
        public static void EnsureTrayAtLogon(Action<LogLevel, string> log)
        {
            try
            {
                if (!Elevation.IsElevated || IsTestBuild) return;
                string exe = PreferredExe;
                if (exe == null) return;
                string sid;
                using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                    sid = id.User == null ? null : id.User.Value;
                if (string.IsNullOrEmpty(sid)) return;
                string error;
                if (!CreateTrayTask(exe, sid, out error))
                    Emit(log, LogLevel.Warn, "No se pudo configurar el arranque automático con Windows: " + error);
                else
                    Proc.Run("schtasks.exe", "/Delete /TN " + Cmd.Quote(LegacyTrayTaskName) + " /F", null, 20000,
                        System.Threading.CancellationToken.None);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque automático con Windows: " + ex.Message);
            }
        }

        /// <summary>
        /// XML de la tarea. Se usa XML y no las opciones de schtasks porque estas
        /// dejan los valores por defecto que impiden arrancar con batería, cierran
        /// ClamGuard al desenchufar el portátil y lo matan a las 72 horas.
        /// </summary>
        public static string BuildTrayTaskXml(string exe, string sid)
        {
            string e = System.Security.SecurityElement.Escape(exe);
            string s = System.Security.SecurityElement.Escape(sid);
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>Inicia ClamGuard en la bandeja al iniciar sesión.</Description></RegistrationInfo>\r\n" +
                "  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + s + "</UserId></LogonTrigger></Triggers>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>" + s + "</UserId>" +
                "<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings>\r\n" +
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
                "    <AllowHardTerminate>false</AllowHardTerminate>\r\n" +
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
                "    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n" +
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
                "    <Priority>4</Priority>\r\n" +
                "    <Enabled>true</Enabled>\r\n" +
                "  </Settings>\r\n" +
                "  <Actions Context=\"Author\"><Exec><Command>" + e + "</Command><Arguments>--tray</Arguments></Exec></Actions>\r\n" +
                "</Task>\r\n";
        }

        private static bool CreateTrayTask(string exe, string sid, out string error)
        {
            error = string.Empty;
            // El XML se escribe en la carpeta de instalación (solo administradores),
            // nunca en %TEMP%, para que nadie lo cambie entre escribirlo y registrarlo.
            string xmlPath = Path.Combine(InstallDir, "tray-task-" + sid + ".xml");
            try
            {
                File.WriteAllText(xmlPath, BuildTrayTaskXml(exe, sid), System.Text.Encoding.Unicode);
                string arguments = "/Create /TN " + Cmd.Quote(TrayTaskNameFor(sid)) + " /XML " + Cmd.Quote(xmlPath) + " /F";
                ProcessResult r = Proc.Run("schtasks.exe", arguments, null, 30000, System.Threading.CancellationToken.None);
                if (r.ExitCode != 0)
                {
                    error = (r.Error + " " + r.Output).Trim();
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                try { File.Delete(xmlPath); } catch { }
            }
        }

        /// <summary>
        /// Quita las tareas de arranque de todos los usuarios (desinstalación).
        /// </summary>
        public static void RemoveTrayTasks()
        {
            try
            {
                ProcessResult list = Proc.Run("schtasks.exe", "/Query /FO CSV /NH", null, 30000,
                    System.Threading.CancellationToken.None);
                System.Collections.Generic.List<string> names = new System.Collections.Generic.List<string>();
                names.Add(LegacyTrayTaskName);
                // La del usuario actual se borra aunque falle el listado.
                try
                {
                    using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                        if (id.User != null) names.Add(TrayTaskNameFor(id.User.Value));
                }
                catch
                {
                }
                foreach (string line in (list.Output ?? string.Empty).Split('\n'))
                {
                    string l = line.Trim();
                    if (!l.StartsWith("\"\\" + TrayTaskPrefix, StringComparison.OrdinalIgnoreCase)) continue;
                    int end = l.IndexOf('"', 1);
                    if (end > 2) names.Add(l.Substring(2, end - 2));
                }
                foreach (string name in names)
                    Proc.Run("schtasks.exe", "/Delete /TN " + Cmd.Quote(name) + " /F", null, 20000,
                        System.Threading.CancellationToken.None);
            }
            catch
            {
            }
        }

        // ------------------------------------------------------------------
        // Acceso directo en el menú Inicio (para todos los usuarios)
        // ------------------------------------------------------------------

        public static string StartMenuShortcut
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                    AppPaths.ProductName + ".lnk");
            }
        }

        public static void CreateStartMenuShortcut(string exe)
        {
            object shell = null;
            object link = null;
            try
            {
                Type type = Type.GetTypeFromProgID("WScript.Shell");
                if (type == null) return;
                shell = Activator.CreateInstance(type);
                link = type.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell,
                    new object[] { StartMenuShortcut });
                Type linkType = link.GetType();
                linkType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { exe });
                linkType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, link, new object[] { Path.GetDirectoryName(exe) });
                linkType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, link, new object[] { exe + ",0" });
                linkType.InvokeMember("Description", BindingFlags.SetProperty, null, link, new object[] { "Antivirus ClamGuard (ClamAV)" });
                linkType.InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo crear el acceso directo del menú Inicio: " + ex.Message);
            }
            finally
            {
                if (link != null) { try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(link); } catch { } }
                if (shell != null) { try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); } catch { } }
            }
        }

        // ------------------------------------------------------------------
        // Desinstalación
        // ------------------------------------------------------------------

        /// <summary>
        /// Borra la copia instalada cuando no es el ejecutable en uso. Si lo es,
        /// la limpieza final de la desinstalación se encarga de ella.
        /// </summary>
        public static void RemoveInstalledCopy(Action<LogLevel, string> log)
        {
            try
            {
                if (IsRunningInstalled || !Directory.Exists(InstallDir)) return;
                string[] files = Directory.GetFiles(InstallDir);
                for (int i = 0; i < files.Length; i++)
                {
                    string name = Path.GetFileName(files[i]);
                    if (name.StartsWith(ExeName, StringComparison.OrdinalIgnoreCase))
                    {
                        try { File.Delete(files[i]); } catch { }
                    }
                }
                if (Directory.GetFileSystemEntries(InstallDir).Length == 0) Directory.Delete(InstallDir);
                Emit(log, LogLevel.Ok, "Eliminada la copia de ClamGuard en " + InstallDir + ".");
            }
            catch (Exception ex)
            {
                Emit(log, LogLevel.Warn, "No se pudo eliminar " + InstallDir + ": " + ex.Message);
            }
        }

        public static bool SamePath(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
            try
            {
                return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static void Emit(Action<LogLevel, string> log, LogLevel level, string message)
        {
            if (log != null) { try { log(level, message); } catch { } }
            else AppLog.Write(level, message);
        }
    }
}
