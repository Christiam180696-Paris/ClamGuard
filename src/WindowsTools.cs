using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Ejecuta una herramienta de Windows. La página Herramientas la recibe
    /// por parámetro para que las pruebas usen una falsa y nunca lancen
    /// sfc, DISM, chkdsk ni ninguna otra herramienta real.
    /// </summary>
    public interface IToolRunner
    {
        ProcessResult Run(string exe, string arguments, Encoding outputEncoding, int timeoutMs,
            CancellationToken token, Action<string> onLine);
    }

    public sealed class RealToolRunner : IToolRunner
    {
        public ProcessResult Run(string exe, string arguments, Encoding outputEncoding, int timeoutMs,
            CancellationToken token, Action<string> onLine)
        {
            Action<string, bool> callback = null;
            if (onLine != null)
            {
                callback = delegate(string line, bool isError) { onLine(line); };
            }
            // Proc.RunStreaming resuelve el nombre a su ruta completa en System32.
            // Al cancelar se terminan también los hijos (DISM.exe -> DismHost.exe).
            return Proc.RunStreaming(exe, arguments, null, timeoutMs, token, callback, null, false,
                outputEncoding ?? EncodingFor(exe), true);
        }

        /// <summary>
        /// sfc.exe escribe UTF-16LE cuando se redirige su salida; las demás
        /// herramientas de consola usan la página de códigos OEM.
        /// </summary>
        public static Encoding EncodingFor(string exe)
        {
            string name = string.Empty;
            try { name = Path.GetFileNameWithoutExtension(exe ?? string.Empty); }
            catch { }
            if (string.Equals(name, "sfc", StringComparison.OrdinalIgnoreCase)) return Encoding.Unicode;
            return OemEncoding();
        }

        public static Encoding OemEncoding()
        {
            try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
            catch { return Encoding.Default; }
        }
    }

    public enum ToolOutcome
    {
        Ok,
        FixedProblems,
        ProblemsNotFixed,
        NeedsOfflineRepair,
        AlreadyRunning,
        Canceled,
        Failed,
        Unknown
    }

    public sealed class ToolReport
    {
        public ToolOutcome Outcome;
        /// <summary>Frase en español para la tarjeta (se traduce con L10n.Tr al mostrarla).</summary>
        public string Summary;
        /// <summary>Salida completa de la herramienta.</summary>
        public string Detail;
        public int ExitCode;
    }

    /// <summary>
    /// Interpreta la salida de las herramientas de Windows en inglés y en
    /// español. Se usa primero el código de salida cuando está documentado y,
    /// si no basta, frases inequívocas de la salida (comparadas sin tildes,
    /// en minúsculas y con los espacios y saltos de línea unificados).
    /// </summary>
    public static class ToolParsers
    {
        public const string SummaryCanceled = "Operación cancelada.";
        public const string SummaryAnotherOperation = "Ya hay otra operación de mantenimiento o reparación en curso. Espera a que termine y vuelve a intentarlo.";
        public const string SummaryRepairPending = "Hay una reparación del sistema pendiente. Reinicia Windows y vuelve a intentarlo.";

        public const string SfcOk = "Windows no encontró problemas en los archivos del sistema.";
        public const string SfcFixed = "Se encontraron archivos del sistema dañados y se repararon.";
        public const string SfcNotFixed = "Hay archivos del sistema dañados que no se pudieron reparar. Ejecuta DISM y vuelve a ejecutar SFC.";
        public const string SfcFailed = "SFC no pudo completar la comprobación.";
        public const string SfcUnknown = "SFC terminó sin un resultado claro. Revisa el detalle.";

        public const string DismOk = "DISM terminó correctamente: la imagen de Windows está en buen estado.";
        public const string DismRestart = "DISM reparó la imagen de Windows. Reinicia el equipo para completar la reparación.";
        public const string DismNoSource = "DISM no encontró o no pudo descargar los archivos necesarios para reparar la imagen de Windows.";
        public const string DismFailed = "DISM no pudo completar la reparación.";

        public const string ChkdskOk = "No se encontraron problemas en el sistema de archivos.";
        public const string ChkdskFixed = "Se corrigieron problemas en el sistema de archivos.";
        public const string ChkdskOffline = "Se encontraron problemas en el sistema de archivos que hay que reparar sin conexión.";
        public const string ChkdskUnknown = "La comprobación del disco terminó sin un resultado claro. Revisa el detalle.";
        public const string ChkdskFailed = "No se pudo comprobar el disco.";

        public const string GenericOk = "La operación terminó correctamente.";
        public const string GenericFailed = "La operación no se pudo completar.";

        // Códigos de DISM (HRESULT) documentados.
        private const int ErrorSuccessRebootRequired = 3010;
        private static readonly int DismSourceNotFound = unchecked((int)0x800F081F);
        private static readonly int DismSourceNotDownloaded = unchecked((int)0x800F0906);
        private static readonly int DismSourceNotDownloaded2 = unchecked((int)0x800F0907);

        private static readonly Regex PercentRegex = new Regex(@"(\d{1,3})(?:[.,]\d+)?\s*%", RegexOptions.CultureInvariant);

        /// <summary>
        /// Porcentaje de una línea de progreso o -1. Si hay varios (chkdsk:
        /// «Stage: 55%; Total: 30%»), se usa el último, que es el total.
        /// </summary>
        public static int ParsePercent(string line)
        {
            if (string.IsNullOrEmpty(line)) return -1;
            MatchCollection matches = PercentRegex.Matches(line);
            if (matches.Count == 0) return -1;
            int value;
            if (!int.TryParse(matches[matches.Count - 1].Groups[1].Value, NumberStyles.None,
                CultureInfo.InvariantCulture, out value)) return -1;
            if (value < 0 || value > 100) return -1;
            return value;
        }

        public static ToolReport Sfc(int exitCode, string output, bool canceled)
        {
            if (canceled) return Make(ToolOutcome.Canceled, SummaryCanceled, exitCode, output);
            string text = Normalize(output);
            if (Has(text, "unable to fix some of them", "found corrupt files but was unable", "no pudo reparar algunos"))
                return Make(ToolOutcome.ProblemsNotFixed, SfcNotFixed, exitCode, output);
            if (Has(text, "found corrupt files and successfully repaired", "successfully repaired them", "los reparo correctamente"))
                return Make(ToolOutcome.FixedProblems, SfcFixed, exitCode, output);
            if (Has(text, "did not find any integrity violations", "no encontro ninguna infraccion de integridad"))
                return Make(ToolOutcome.Ok, SfcOk, exitCode, output);
            if (Has(text, "another servicing or repair operation", "otra operacion de mantenimiento o reparacion"))
                return Make(ToolOutcome.AlreadyRunning, SummaryAnotherOperation, exitCode, output);
            if (Has(text, "system repair pending", "reparacion del sistema pendiente"))
                return Make(ToolOutcome.AlreadyRunning, SummaryRepairPending, exitCode, output);
            if (Has(text, "could not perform the requested operation", "no pudo realizar la operacion solicitada",
                "could not start the repair service", "no pudo iniciar el servicio de reparacion",
                "must be an administrator", "ser un administrador"))
                return Make(ToolOutcome.Failed, SfcFailed, exitCode, output);
            // sfc no documenta sus códigos de salida: sin frase reconocida solo
            // se sabe que falló si el código no es 0.
            if (exitCode != 0) return Make(ToolOutcome.Failed, SfcFailed, exitCode, output);
            return Make(ToolOutcome.Unknown, SfcUnknown, exitCode, output);
        }

        public static ToolReport Dism(int exitCode, string output, bool canceled)
        {
            if (canceled) return Make(ToolOutcome.Canceled, SummaryCanceled, exitCode, output);
            if (exitCode == 0) return Make(ToolOutcome.Ok, DismOk, exitCode, output);
            if (exitCode == ErrorSuccessRebootRequired) return Make(ToolOutcome.FixedProblems, DismRestart, exitCode, output);
            string text = Normalize(output);
            if (exitCode == DismSourceNotFound || exitCode == DismSourceNotDownloaded || exitCode == DismSourceNotDownloaded2 ||
                Has(text, "source files could not be found", "source files could not be downloaded",
                    "no se encontraron los archivos de origen", "no se pudieron descargar los archivos de origen"))
                return Make(ToolOutcome.ProblemsNotFixed, DismNoSource, exitCode, output);
            if (Has(text, "another servicing or repair operation", "otra operacion de mantenimiento o reparacion"))
                return Make(ToolOutcome.AlreadyRunning, SummaryAnotherOperation, exitCode, output);
            if (Has(text, "system repair pending", "reparacion del sistema pendiente"))
                return Make(ToolOutcome.AlreadyRunning, SummaryRepairPending, exitCode, output);
            return Make(ToolOutcome.Failed, DismFailed, exitCode, output);
        }

        /// <summary>
        /// chkdsk X: /scan. Es conservador: solo propone la reparación sin
        /// conexión ante una frase inequívoca; el código 3 por sí solo
        /// («no se pudo comprobar o hay errores sin corregir») queda en Unknown.
        /// </summary>
        public static ToolReport ChkdskScan(int exitCode, string output, bool canceled)
        {
            if (canceled) return Make(ToolOutcome.Canceled, SummaryCanceled, exitCode, output);
            string text = Normalize(output);
            // «no encontró problemas» contiene «encontró problemas»: se quita antes.
            string withoutNegations = text.Replace("no encontro problemas", " ").Replace("found no problems", " ");
            if (Has(withoutNegations, "/spotfix", "fixed offline", "corregirse sin conexion", "repararse sin conexion",
                "found problems", "encontro problemas"))
                return Make(ToolOutcome.NeedsOfflineRepair, ChkdskOffline, exitCode, output);
            if (exitCode == 0) return Make(ToolOutcome.Ok, ChkdskOk, exitCode, output);
            if (exitCode == 1) return Make(ToolOutcome.FixedProblems, ChkdskFixed, exitCode, output);
            if (exitCode == 2) return Make(ToolOutcome.Ok, ChkdskOk, exitCode, output);
            if (exitCode == 3) return Make(ToolOutcome.Unknown, ChkdskUnknown, exitCode, output);
            return Make(ToolOutcome.Failed, ChkdskFailed, exitCode, output);
        }

        public static ToolReport Generic(int exitCode, string output, bool canceled)
        {
            if (canceled) return Make(ToolOutcome.Canceled, SummaryCanceled, exitCode, output);
            if (exitCode == 0) return Make(ToolOutcome.Ok, GenericOk, exitCode, output);
            return Make(ToolOutcome.Failed, GenericFailed, exitCode, output);
        }

        private static ToolReport Make(ToolOutcome outcome, string summary, int exitCode, string output)
        {
            ToolReport report = new ToolReport();
            report.Outcome = outcome;
            report.Summary = summary;
            report.Detail = output ?? string.Empty;
            report.ExitCode = exitCode;
            return report;
        }

        private static bool Has(string text, params string[] patterns)
        {
            for (int i = 0; i < patterns.Length; i++)
            {
                if (text.IndexOf(patterns[i], StringComparison.Ordinal) >= 0) return true;
            }
            return false;
        }

        /// <summary>
        /// Minúsculas, sin tildes ni diéresis y con todos los espacios y saltos
        /// de línea reducidos a un espacio (las herramientas parten frases largas).
        /// </summary>
        public static string Normalize(string text)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            string decomposed = text.Normalize(NormalizationForm.FormD);
            StringBuilder sb = new StringBuilder(decomposed.Length);
            bool space = false;
            for (int i = 0; i < decomposed.Length; i++)
            {
                char c = decomposed[i];
                if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark) continue;
                if (char.IsWhiteSpace(c) || c == '\0')
                {
                    if (!space && sb.Length > 0) sb.Append(' ');
                    space = true;
                    continue;
                }
                space = false;
                sb.Append(char.ToLowerInvariant(c));
            }
            return sb.ToString().Trim();
        }
    }

    /// <summary>Unidad fija para las herramientas de disco.</summary>
    public sealed class ToolDrive
    {
        /// <summary>Letra con dos puntos («C:»).</summary>
        public string Letter;
        public string Label;
        /// <summary>Sistema de archivos («NTFS», «FAT32»…).</summary>
        public string Format;
        public long SizeBytes;
        /// <summary>«SSD», «HDD» o vacío si no se sabe.</summary>
        public string MediaType;

        public bool IsNtfs
        {
            get { return string.Equals(Format, "NTFS", StringComparison.OrdinalIgnoreCase); }
        }

        /// <summary>Texto del selector: «C: Windows · NTFS · 476 GB · SSD» (sin nombre: «E: exFAT · 60 GB»).</summary>
        public override string ToString()
        {
            List<string> parts = new List<string>();
            if (!string.IsNullOrEmpty(Label)) parts.Add(Label);
            if (!string.IsNullOrEmpty(Format)) parts.Add(Format);
            if (SizeBytes > 0) parts.Add(ClamAv.FormatBytes(SizeBytes));
            if (!string.IsNullOrEmpty(MediaType)) parts.Add(MediaType);
            string letter = Letter ?? string.Empty;
            if (parts.Count == 0) return letter;
            return letter + " " + string.Join(" · ", parts.ToArray());
        }
    }

    /// <summary>Unidades fijas del equipo y su tipo (SSD o HDD) si Windows lo sabe.</summary>
    public static class ToolDrives
    {
        private const string StorageNamespace = @"root\Microsoft\Windows\Storage";

        /// <summary>Unidades fijas listas (DriveInfo), sin el tipo de disco.</summary>
        public static IList<ToolDrive> FromSystem()
        {
            List<ToolDrive> drives = new List<ToolDrive>();
            DriveInfo[] all;
            try { all = DriveInfo.GetDrives(); }
            catch (Exception ex)
            {
                AppLog.Warn("Herramientas: no se pudieron enumerar las unidades: " + ex.Message);
                return drives;
            }
            foreach (DriveInfo info in all)
            {
                try
                {
                    if (info.DriveType != DriveType.Fixed || !info.IsReady) continue;
                    ToolDrive drive = new ToolDrive();
                    drive.Letter = info.Name.Substring(0, 2).ToUpperInvariant();
                    drive.Label = info.VolumeLabel ?? string.Empty;
                    drive.Format = info.DriveFormat ?? string.Empty;
                    drive.SizeBytes = info.TotalSize;
                    drive.MediaType = string.Empty;
                    drives.Add(drive);
                }
                catch (Exception)
                {
                    // Una unidad que deja de responder mientras se mira se omite.
                }
            }
            return drives;
        }

        /// <summary>
        /// «C:» → «SSD»/«HDD» con MSFT_Partition (letra → disco) y
        /// MSFT_PhysicalDisk (MediaType 3 = HDD, 4 = SSD). Si algo falla, un
        /// diccionario vacío: el selector no muestra el tipo. Es lento: no se
        /// llama desde el hilo de la interfaz.
        /// </summary>
        public static IDictionary<string, string> DetectMediaTypes()
        {
            Dictionary<string, string> result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                Dictionary<string, string> diskTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (System.Management.ManagementBaseObject o in Query("SELECT DeviceId, MediaType FROM MSFT_PhysicalDisk"))
                {
                    using (o)
                    {
                        object id = o["DeviceId"];
                        object media = o["MediaType"];
                        if (id == null || media == null) continue;
                        int type = Convert.ToInt32(media, CultureInfo.InvariantCulture);
                        string name = type == 4 ? "SSD" : type == 3 ? "HDD" : string.Empty;
                        if (name.Length > 0) diskTypes[Convert.ToString(id, CultureInfo.InvariantCulture)] = name;
                    }
                }
                if (diskTypes.Count == 0) return result;
                foreach (System.Management.ManagementBaseObject o in Query("SELECT DriveLetter, DiskNumber FROM MSFT_Partition"))
                {
                    using (o)
                    {
                        object letter = o["DriveLetter"];
                        object disk = o["DiskNumber"];
                        if (letter == null || disk == null) continue;
                        char c = Convert.ToChar(letter, CultureInfo.InvariantCulture);
                        if (!char.IsLetter(c)) continue;
                        string type;
                        if (diskTypes.TryGetValue(Convert.ToString(disk, CultureInfo.InvariantCulture), out type))
                            result[char.ToUpperInvariant(c) + ":"] = type;
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Herramientas: no se pudo saber el tipo de los discos: " + ex.Message);
                result.Clear();
            }
            return result;
        }

        private static List<System.Management.ManagementBaseObject> Query(string wql)
        {
            List<System.Management.ManagementBaseObject> list = new List<System.Management.ManagementBaseObject>();
            System.Management.ManagementScope scope = new System.Management.ManagementScope(StorageNamespace);
            scope.Options.Timeout = TimeSpan.FromSeconds(20);
            System.Management.EnumerationOptions options = new System.Management.EnumerationOptions();
            options.Timeout = TimeSpan.FromSeconds(20);
            options.ReturnImmediately = true;
            options.Rewindable = false;
            using (System.Management.ManagementObjectSearcher searcher = new System.Management.ManagementObjectSearcher(
                scope, new System.Management.ObjectQuery(wql), options))
            using (System.Management.ManagementObjectCollection results = searcher.Get())
            {
                foreach (System.Management.ManagementBaseObject o in results) list.Add(o);
            }
            return list;
        }
    }

    /// <summary>
    /// Último resultado de cada herramienta (tools.json en la carpeta de datos),
    /// guardado con el mismo mecanismo que la configuración (JsonStore).
    /// </summary>
    public static class ToolResultStore
    {
        public const string Cleanup = "cleanup";
        public const string Sfc = "sfc";
        public const string Dism = "dism";
        public const string Chkdsk = "chkdsk";
        public const string Defrag = "defrag";
        public const string Dns = "dns";
        public const string Winsock = "winsock";

        public static readonly string[] Keys = new string[] { Cleanup, Sfc, Dism, Chkdsk, Defrag, Dns, Winsock };

        private static readonly object Sync = new object();

        public static void Save(string toolKey, DateTime whenUtc, string summary)
        {
            Update(toolKey, whenUtc, delegate(ToolResultEntry entry) { entry.Summary = summary; });
        }

        public static bool TryGet(string toolKey, out DateTime whenUtc, out string summary)
        {
            whenUtc = DateTime.MinValue;
            summary = null;
            ToolResultEntry entry = Find(toolKey);
            if (entry == null) return false;
            DateTime? when = AppState.ParseUtc(entry.WhenUtc);
            if (!when.HasValue) return false;
            whenUtc = when.Value;
            summary = entry.Summary ?? string.Empty;
            return true;
        }

        public static void SaveCleanup(DateTime whenUtc, long bytesFreed)
        {
            Update(Cleanup, whenUtc, delegate(ToolResultEntry entry) { entry.BytesFreed = Math.Max(0, bytesFreed); });
        }

        public static bool TryGetCleanup(out DateTime whenUtc, out long bytesFreed)
        {
            whenUtc = DateTime.MinValue;
            bytesFreed = 0;
            ToolResultEntry entry = Find(Cleanup);
            if (entry == null || !entry.BytesFreed.HasValue) return false;
            DateTime? when = AppState.ParseUtc(entry.WhenUtc);
            if (!when.HasValue) return false;
            whenUtc = when.Value;
            bytesFreed = entry.BytesFreed.Value;
            return true;
        }

        private static void Update(string toolKey, DateTime whenUtc, Action<ToolResultEntry> change)
        {
            if (string.IsNullOrEmpty(toolKey)) return;
            lock (Sync)
            {
                try
                {
                    // Un archivo dañado se descarta y se empieza de cero.
                    ToolResultsData data = Load() ?? new ToolResultsData();
                    if (data.Entries == null) data.Entries = new List<ToolResultEntry>();
                    ToolResultEntry entry = FindIn(data, toolKey);
                    if (entry == null)
                    {
                        entry = new ToolResultEntry();
                        entry.Key = toolKey;
                        data.Entries.Add(entry);
                    }
                    if (whenUtc.Kind == DateTimeKind.Unspecified) whenUtc = DateTime.SpecifyKind(whenUtc, DateTimeKind.Utc);
                    entry.WhenUtc = AppState.ToUtc(whenUtc);
                    change(entry);
                    JsonStore.Save(AppPaths.ToolResultsFile, data);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo guardar el resultado de la herramienta " + toolKey + ": " + ex.Message);
                }
            }
        }

        private static ToolResultEntry Find(string toolKey)
        {
            if (string.IsNullOrEmpty(toolKey)) return null;
            lock (Sync)
            {
                try { return FindIn(Load(), toolKey); }
                catch { return null; }
            }
        }

        private static ToolResultEntry FindIn(ToolResultsData data, string toolKey)
        {
            if (data == null || data.Entries == null) return null;
            for (int i = 0; i < data.Entries.Count; i++)
            {
                ToolResultEntry entry = data.Entries[i];
                if (entry != null && string.Equals(entry.Key, toolKey, StringComparison.OrdinalIgnoreCase)) return entry;
            }
            return null;
        }

        /// <summary>Null si no existe o no se puede leer.</summary>
        private static ToolResultsData Load()
        {
            try
            {
                if (!File.Exists(AppPaths.ToolResultsFile)) return null;
                using (FileStream fs = File.OpenRead(AppPaths.ToolResultsFile))
                {
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(ToolResultsData));
                    return ser.ReadObject(fs) as ToolResultsData;
                }
            }
            catch
            {
                return null;
            }
        }
    }

    [DataContract]
    public sealed class ToolResultsData : IExtensibleDataObject
    {
        public ExtensionDataObject ExtensionData { get; set; }
        [DataMember(Order = 1)] public List<ToolResultEntry> Entries = new List<ToolResultEntry>();
    }

    [DataContract]
    public sealed class ToolResultEntry : IExtensibleDataObject
    {
        public ExtensionDataObject ExtensionData { get; set; }
        [DataMember(Order = 1)] public string Key;
        [DataMember(Order = 2)] public string WhenUtc;
        [DataMember(Order = 3, EmitDefaultValue = false)] public string Summary;
        [DataMember(Order = 4, EmitDefaultValue = false)] public long? BytesFreed;
    }
}
