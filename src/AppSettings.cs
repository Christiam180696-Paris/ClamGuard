using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    [DataContract]
    public sealed class AppSettings : IExtensibleDataObject
    {
        /// <summary>
        /// Campos de una versión más nueva que esta no conoce: se conservan al
        /// guardar (por ejemplo, el servicio de una versión anterior no los borra).
        /// </summary>
        public ExtensionDataObject ExtensionData { get; set; }

        [DataMember(Order = 1)] public string ClamAvDirectory;
        [DataMember(Order = 2)] public List<string> MonitorPaths;
        [DataMember(Order = 3)] public List<string> QuickScanPaths;
        [DataMember(Order = 4)] public int UpdateIntervalHours;
        [DataMember(Order = 5)] public bool ScanRemovableDrives;
        [DataMember(Order = 6)] public bool OnAccessEnabled;
        [DataMember(Order = 7)] public string QuarantineAction;
        [DataMember(Order = 8)] public int ClamdPort;
        [DataMember(Order = 9)] public bool PauseDefender;
        [DataMember(Order = 10)] public int MaxScanFileSizeMB;
        [DataMember(Order = 11)] public string Language;
        [DataMember(Order = 12)] public int SettingsVersion;
        [DataMember(Order = 13)] public bool DetectPua;
        [DataMember(Order = 14)] public bool ScheduledScanEnabled;
        /// <summary>0 = todos los días; 1 = lunes … 7 = domingo.</summary>
        [DataMember(Order = 15)] public int ScheduledScanDay;
        [DataMember(Order = 16)] public int ScheduledScanHour;
        [DataMember(Order = 17)] public List<string> ExcludedPaths;
        [DataMember(Order = 18)] public List<string> ExcludedExtensions;
        [DataMember(Order = 19)] public List<string> ExtraSignatureUrls;
        [DataMember(Order = 20)] public bool ContextMenuEnabled;

        /// <summary>Días que se conservan los archivos en cuarentena (0 = siempre).</summary>
        [DataMember(Order = 21)] public int QuarantineMaxDays;
        /// <summary>Espacio máximo de la cuarentena en MB; se borran los más antiguos.</summary>
        [DataMember(Order = 22)] public int QuarantineMaxTotalMB;
        /// <summary>Ejecutar clamd con la cuenta LocalService en lugar de SYSTEM.</summary>
        [DataMember(Order = 23)] public bool ClamdLowPrivilege;
        /// <summary>Hilos de análisis de la protección residente.</summary>
        [DataMember(Order = 24)] public int ScanThreads;
        /// <summary>Vigilar también Escritorio, Descargas, Documentos y temporal de todos los usuarios.</summary>
        [DataMember(Order = 25)] public bool MonitorAllProfiles;
        /// <summary>Protección anti-ransomware por archivos trampa.</summary>
        [DataMember(Order = 26)] public bool AntiRansomwareEnabled;
        /// <summary>Vigilar también AppData, Inicio, la raíz de ProgramData y los adjuntos de Outlook.</summary>
        [DataMember(Order = 27)] public bool MonitorExtendedPaths;
        /// <summary>Analizar los programas al arrancar (requiere la protección al acceder). Si falta: true.</summary>
        [DataMember(Order = 28)] public bool ScanOnProcessStart;
        /// <summary>Protección DNS (la aplica el servicio). Desactivada por defecto.</summary>
        [DataMember(Order = 29)] public bool DnsProtectionEnabled;
        /// <summary>«cloudflare», «adguard» o «custom».</summary>
        [DataMember(Order = 30)] public string DnsProvider;
        /// <summary>Personalizado: 1 o 2 IPv4 (separadas por comas).</summary>
        [DataMember(Order = 31)] public string DnsCustomV4;
        /// <summary>Personalizado: IPv6 opcionales.</summary>
        [DataMember(Order = 32)] public string DnsCustomV6;

        public const int CurrentSettingsVersion = 3;

        public AppSettings()
        {
            ApplyDefaults();
            SettingsVersion = CurrentSettingsVersion;
            Normalize();
        }

        /// <summary>
        /// Valores por defecto. La protección al acceder y el análisis de USB
        /// vienen activados: sin ellos el residente no vigila nada. La pausa de
        /// Windows Defender no, porque ClamGuard no bloquea la ejecución como él.
        /// </summary>
        private void ApplyDefaults()
        {
            OnAccessEnabled = true;
            ScanRemovableDrives = true;
            PauseDefender = false;
            MaxScanFileSizeMB = 200;
            Language = "es-ES";
            ScheduledScanHour = 12;
            QuarantineMaxDays = 0;
            QuarantineMaxTotalMB = 5120;
            ClamdLowPrivilege = true;
            ScanThreads = 2;
            MonitorAllProfiles = true;
            AntiRansomwareEnabled = true;
            MonitorExtendedPaths = true;
            ScanOnProcessStart = true;
            DnsProtectionEnabled = false;
            DnsProvider = "cloudflare";
            DnsCustomV4 = "";
            DnsCustomV6 = "";
        }

        [OnDeserializing]
        private void OnDeserializing(StreamingContext context)
        {
            ApplyDefaults();
            SettingsVersion = 0;
        }

        [OnDeserialized]
        private void OnDeserialized(StreamingContext context)
        {
            if (SettingsVersion < 2)
            {
                // Migración: las versiones anteriores pausaban Defender por
                // defecto. Por seguridad se desactiva una vez; el usuario puede
                // volver a activarlo en Configuración.
                PauseDefender = false;
            }
            if (SettingsVersion < 3)
            {
                // Migración: antes la protección al acceder y el análisis de USB
                // venían desactivados aunque se instalara el residente.
                OnAccessEnabled = true;
                ScanRemovableDrives = true;
                ClamdLowPrivilege = true;
                MonitorAllProfiles = true;
            }
            SettingsVersion = CurrentSettingsVersion;
            Normalize();
        }

        public void Normalize()
        {
            // ClamGuard convive con Windows Defender y ya no lo pausa nunca. El
            // campo se conserva para leer configuraciones antiguas.
            PauseDefender = false;
            string found = AppPaths.FindClamAvDirectory(ClamAvDirectory);
            if (found != null) ClamAvDirectory = found;
            else if (ClamAvDirectory == null) ClamAvDirectory = string.Empty;

            if (MonitorPaths == null || MonitorPaths.Count == 0)
                MonitorPaths = AppPaths.DefaultMonitoredPaths();
            else
                MonitorPaths = CleanPathList(MonitorPaths);

            if (QuickScanPaths == null || QuickScanPaths.Count == 0)
                QuickScanPaths = AppPaths.DefaultQuickScanPaths();
            else
                QuickScanPaths = CleanPathList(QuickScanPaths);

            if (UpdateIntervalHours < 1) UpdateIntervalHours = 4;
            if (UpdateIntervalHours > 168) UpdateIntervalHours = 168;
            if (ClamdPort < 1024 || ClamdPort > 65535) ClamdPort = AppPaths.ClamdPort;
            if (MaxScanFileSizeMB < 1 || MaxScanFileSizeMB > 4096) MaxScanFileSizeMB = 200;
            if (QuarantineMaxDays < 0 || QuarantineMaxDays > 3650) QuarantineMaxDays = 0;
            if (QuarantineMaxTotalMB < 100 || QuarantineMaxTotalMB > 102400) QuarantineMaxTotalMB = 5120;
            if (ScanThreads < 1 || ScanThreads > 8) ScanThreads = 2;
            if (string.IsNullOrEmpty(Language)) Language = "es-ES";
            if (!string.Equals(Language, "en", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(Language, "es-ES", StringComparison.OrdinalIgnoreCase))
                Language = "es-ES";
            if (ScheduledScanDay < 0 || ScheduledScanDay > 7) ScheduledScanDay = 0;
            if (ScheduledScanHour < 0 || ScheduledScanHour > 23) ScheduledScanHour = 12;
            ExcludedPaths = ExcludedPaths == null ? new List<string>() : CleanPathList(ExcludedPaths);
            ExcludedExtensions = CleanExtensions(ExcludedExtensions);
            ExtraSignatureUrls = CleanUrls(ExtraSignatureUrls);
            DnsProvider = (DnsProvider ?? string.Empty).Trim().ToLowerInvariant();
            if (DnsProvider != "cloudflare" && DnsProvider != "adguard" && DnsProvider != "custom")
                DnsProvider = "cloudflare";
            DnsCustomV4 = (DnsCustomV4 ?? string.Empty).Trim();
            DnsCustomV6 = (DnsCustomV6 ?? string.Empty).Trim();
            if (!string.Equals(QuarantineAction, "delete", StringComparison.OrdinalIgnoreCase))
                QuarantineAction = "quarantine";
            else
                QuarantineAction = "delete";
        }

        private static List<string> CleanPathList(List<string> input)
        {
            List<string> result = new List<string>();
            for (int i = 0; i < input.Count; i++)
            {
                if (string.IsNullOrEmpty(input[i])) continue;
                string path;
                try
                {
                    path = Path.GetFullPath(input[i].Trim().Trim('"')).TrimEnd('\\');
                }
                catch
                {
                    continue;
                }
                if (!AppPaths.ContainsPath(result, path)) result.Add(path);
            }
            return result;
        }

        private static List<string> CleanExtensions(List<string> input)
        {
            List<string> result = new List<string>();
            if (input == null) return result;
            for (int i = 0; i < input.Count; i++)
            {
                string ext = (input[i] ?? string.Empty).Trim().TrimStart('*').Trim();
                if (ext.Length == 0) continue;
                if (!ext.StartsWith(".")) ext = "." + ext;
                if (ext.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) continue;
                ext = ext.ToLowerInvariant();
                if (!result.Contains(ext)) result.Add(ext);
            }
            return result;
        }

        private static List<string> CleanUrls(List<string> input)
        {
            List<string> result = new List<string>();
            if (input == null) return result;
            for (int i = 0; i < input.Count; i++)
            {
                string url = (input[i] ?? string.Empty).Trim();
                if (IsValidSignatureUrl(url) && !result.Contains(url)) result.Add(url);
            }
            return result;
        }

        /// <summary>
        /// Solo se aceptan URL https que terminen en una extensión de base de
        /// firmas de ClamAV o reglas YARA.
        /// </summary>
        public static bool IsValidSignatureUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) return false;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
            if (url.IndexOfAny(new char[] { '"', ' ', '\r', '\n', '\t' }) >= 0) return false;
            return IsSignatureFileName(Path.GetFileName(uri.AbsolutePath));
        }

        public static readonly string[] SignatureExtensions = new string[]
        {
            ".ndb", ".hdb", ".hsb", ".mdb", ".msb", ".ldb", ".cdb", ".ndu", ".ldu",
            ".yar", ".yara", ".ign2", ".fp", ".sfp", ".cbc", ".pdb", ".gdb", ".wdb", ".ftm", ".idb", ".crb"
        };

        public static bool IsSignatureFileName(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            string ext = Path.GetExtension(name).ToLowerInvariant();
            for (int i = 0; i < SignatureExtensions.Length; i++)
                if (ext == SignatureExtensions[i]) return true;
            return false;
        }

        /// <summary>
        /// Indica si una ruta está en la lista de exclusiones del usuario.
        /// </summary>
        public bool IsUserExcluded(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (ExcludedPaths != null)
            {
                for (int i = 0; i < ExcludedPaths.Count; i++)
                {
                    if (AppPaths.IsUnder(path, ExcludedPaths[i])) return true;
                }
            }
            if (ExcludedExtensions != null && ExcludedExtensions.Count > 0)
            {
                string ext;
                try { ext = Path.GetExtension(path).ToLowerInvariant(); }
                catch { return false; }
                if (ext.Length > 0 && ExcludedExtensions.Contains(ext)) return true;
            }
            return false;
        }

        public bool IsResidentScanEnabled { get { return OnAccessEnabled; } }
        public bool IsDeletePolicy { get { return string.Equals(QuarantineAction, "delete", StringComparison.OrdinalIgnoreCase); } }

        public static AppSettings Load()
        {
            try
            {
                if (File.Exists(AppPaths.SettingsFile))
                {
                    using (FileStream fs = File.OpenRead(AppPaths.SettingsFile))
                    {
                        DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(AppSettings));
                        AppSettings settings = (AppSettings)ser.ReadObject(fs);
                        if (settings != null)
                        {
                            settings.Normalize();
                            return settings;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer la configuración; se usan valores por defecto: " + ex.Message);
            }
            AppSettings defaults = new AppSettings();
            defaults.Normalize();
            return defaults;
        }

        public void Save()
        {
            JsonStore.Save(AppPaths.SettingsFile, this);
        }
    }

    [DataContract]
    public sealed class AppState : IExtensibleDataObject
    {
        /// <summary>Campos de versiones más nuevas: se conservan al guardar.</summary>
        public ExtensionDataObject ExtensionData { get; set; }

        [DataMember(Order = 1)] public string LastUpdateUtc;
        [DataMember(Order = 2)] public string LastUpdateMessage;
        [DataMember(Order = 3)] public bool LastUpdateOk;
        [DataMember(Order = 4)] public string LastThreatUtc;
        [DataMember(Order = 5)] public string LastThreatName;
        [DataMember(Order = 6)] public string LastThreatPath;
        [DataMember(Order = 7)] public string LastScanUtc;
        [DataMember(Order = 8)] public long LastScanFiles;
        [DataMember(Order = 9)] public int LastScanThreats;
        [DataMember(Order = 10)] public string LastScheduledScanUtc;
        /// <summary>Estado del motor del residente (ver EngineHealth).</summary>
        [DataMember(Order = 11)] public string EngineStatus;
        [DataMember(Order = 12)] public string EngineDetail;
        [DataMember(Order = 13)] public string EngineStatusUtc;
        /// <summary>Código de producto MSI de ClamAV instalado por ClamGuard.</summary>
        [DataMember(Order = 14)] public string ClamAvProductCode;
        /// <summary>Actualización diaria (DailyUpdate): fecha local yyyy-MM-dd de cada paso.</summary>
        [DataMember(Order = 15)] public string DailyAppDate;
        [DataMember(Order = 16)] public string DailyEngineDate;
        [DataMember(Order = 17)] public string DailyDbDate;
        [DataMember(Order = 18)] public string DailyLastAttemptUtc;
        [DataMember(Order = 19)] public int DailyAttempts;
        /// <summary>Versión de ClamGuard que se intentó instalar y cuántas veces.</summary>
        [DataMember(Order = 20)] public string SelfUpdateTriedVersion;
        [DataMember(Order = 21)] public int SelfUpdateTriedCount;
        /// <summary>Ya se retiraron las exclusiones amplias de Defender de versiones anteriores.</summary>
        [DataMember(Order = 22)] public bool LegacyDefenderExclusionsRemoved;
        /// <summary>Versión de ClamAV que se intentó instalar y cuántas veces.</summary>
        [DataMember(Order = 23)] public string EngineUpdateTriedVersion;
        [DataMember(Order = 24)] public int EngineUpdateTriedCount;
        /// <summary>Última versión de ClamGuard que se ofreció al usuario (sin firma o tras fallar).</summary>
        [DataMember(Order = 25)] public string OfferedVersion;
        /// <summary>Último evento del arranque (StartupEvent.Id) que la interfaz ya avisó.</summary>
        [DataMember(Order = 26)] public long LastStartupEventShown;
        /// <summary>
        /// Último aviso de la protección DNS del servicio (por ejemplo, que el DNS elegido no
        /// responde y se ha desactivado) y su hora; la interfaz lo muestra una vez en la bandeja.
        /// </summary>
        [DataMember(Order = 27)] public string DnsEvent;
        [DataMember(Order = 28)] public string DnsEventUtc;
        /// <summary>DnsEventUtc del último aviso DNS que la interfaz ya mostró.</summary>
        [DataMember(Order = 29)] public string DnsEventShownUtc;

        public static DateTime? ParseUtc(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            DateTime parsed;
            if (DateTime.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out parsed))
                return parsed.ToUniversalTime();
            return null;
        }

        public static string ToUtc(DateTime value)
        {
            return value.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    public static class StateStore
    {

        public static AppState Load()
        {
            try
            {
                if (File.Exists(AppPaths.StateFile))
                {
                    using (FileStream fs = File.OpenRead(AppPaths.StateFile))
                    {
                        DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(AppState));
                        AppState state = (AppState)ser.ReadObject(fs);
                        if (state != null) return state;
                    }
                }
            }
            catch
            {
            }
            return new AppState();
        }

        public static void Mutate(Action<AppState> action)
        {
            if (action == null) return;
            DataLock stateLock = null;
            try
            {
                // Candado en archivo dentro de la carpeta protegida: un mutex
                // global podía retenerlo cualquier programa para bloquear el estado.
                stateLock = DataLock.Acquire("state", TimeSpan.FromSeconds(3));
                AppState state = Load();
                action(state);
                JsonStore.Save(AppPaths.StateFile, state);
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo guardar el estado: " + ex.Message);
            }
            finally
            {
                if (stateLock != null) stateLock.Dispose();
            }
        }

        public static void RecordThreat(string path, string signature)
        {
            Mutate(delegate(AppState s)
            {
                s.LastThreatUtc = AppState.ToUtc(DateTime.UtcNow);
                s.LastThreatName = signature;
                s.LastThreatPath = path;
            });
        }
    }

    public static class JsonStore
    {
        public static void Save<T>(string path, T value)
        {
            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string tmp = path + ".tmp";
                using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                using (System.Xml.XmlDictionaryWriter writer = System.Runtime.Serialization.Json.JsonReaderWriterFactory.CreateJsonWriter(
                    fs, new UTF8Encoding(false), true, true, "  "))
                {
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(T));
                    ser.WriteObject(writer, value);
                    writer.Flush();
                }
                if (File.Exists(path))
                {
                    try
                    {
                        File.Replace(tmp, path, null);
                    }
                    catch
                    {
                        File.Copy(tmp, path, true);
                        File.Delete(tmp);
                    }
                }
                else
                {
                    File.Move(tmp, path);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo escribir " + path + ": " + ex.Message);
            }
        }
    }
}
