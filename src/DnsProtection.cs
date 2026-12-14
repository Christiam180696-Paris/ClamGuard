using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace ClamGuard
{
    /// <summary>Proveedor de la protección DNS.</summary>
    public enum DnsProvider { Cloudflare, AdGuard, Custom }

    /// <summary>Resultado de activar la protección DNS.</summary>
    public enum DnsResult { Applied, HealthFailed, Failed, InvalidProvider }

    /// <summary>Interruptores de la protección DNS.</summary>
    public static class DnsFeatures
    {
        /// <summary>
        /// DNS sobre HTTPS (DoH) en Windows 11. Desactivado en 1.5.0: los valores de
        /// DohFlags, la plantilla con «netsh dns add encryption» y la vuelta atrás no se han
        /// comprobado en un Windows 11 real. Antes de activarlo hay que probar en Windows 11
        /// activar, «netsh dns show encryption», Get-DnsClientDohServerAddress, el estado
        /// «Protegido (cifrado)» y desactivar con la restauración. Es el único interruptor:
        /// RealNetworkConfig.SupportsDoh, DnsPlanner y Ajustes lo leen de aquí.
        /// </summary>
        public static readonly bool DohEnabled = false;
    }

    /// <summary>Servidores y plantilla DoH de un proveedor.</summary>
    public sealed class DnsProviderInfo
    {
        public string[] V4, V6;
        // Null en Personalizado: sin DoH.
        public string DohTemplate;
    }

    public static class DnsProviders
    {
        public const string CloudflareDoh = "https://security.cloudflare-dns.com/dns-query";
        public const string AdGuardDoh = "https://dns.adguard-dns.com/dns-query";

        /// <summary>
        /// Valores del proveedor. Con Custom, 1 o 2 IPv4 y hasta 2 IPv6 opcionales,
        /// separadas por comas, punto y coma o espacios; null si no son válidas.
        /// </summary>
        public static DnsProviderInfo Get(DnsProvider p, string customV4, string customV6)
        {
            DnsProviderInfo info = new DnsProviderInfo();
            if (p == DnsProvider.Cloudflare)
            {
                info.V4 = new string[] { "1.1.1.2", "1.0.0.2" };
                info.V6 = new string[] { "2606:4700:4700::1112", "2606:4700:4700::1002" };
                info.DohTemplate = CloudflareDoh;
                return info;
            }
            if (p == DnsProvider.AdGuard)
            {
                info.V4 = new string[] { "94.140.14.14", "94.140.15.15" };
                info.V6 = new string[] { "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff" };
                info.DohTemplate = AdGuardDoh;
                return info;
            }
            if (p != DnsProvider.Custom) return null;
            string[] v4 = ParseList(customV4, AddressFamily.InterNetwork);
            string[] v6 = ParseList(customV6, AddressFamily.InterNetworkV6);
            if (v4 == null || v4.Length < 1 || v4.Length > 2) return null;
            if (v6 == null || v6.Length > 2) return null;
            info.V4 = v4;
            info.V6 = v6;
            info.DohTemplate = null;
            return info;
        }

        // Devuelve las direcciones de la familia pedida, o null si alguna no es válida.
        private static string[] ParseList(string text, AddressFamily family)
        {
            List<string> result = new List<string>();
            if (string.IsNullOrEmpty(text)) return result.ToArray();
            foreach (string raw in text.Split(new char[] { ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string s = raw.Trim();
                if (s.Length == 0) continue;
                IPAddress ip;
                if (!IPAddress.TryParse(s, out ip) || ip.AddressFamily != family) return null;
                if (family == AddressFamily.InterNetwork)
                {
                    // IPAddress.TryParse acepta «1» como 0.0.0.1: se exigen los cuatro números.
                    string[] parts = s.Split('.');
                    if (parts.Length != 4) return null;
                    // .NET Framework lee «010» como octal: los ceros a la izquierda no se admiten.
                    foreach (string part in parts)
                        if (part.Length > 1 && part[0] == '0') return null;
                }
                // Forma canónica, la misma que devuelve Windows.
                result.Add(ip.ToString());
            }
            return result.ToArray();
        }
    }

    /// <summary>Configuración DNS de un adaptador de red.</summary>
    [DataContract]
    public sealed class AdapterDns
    {
        [DataMember(Order = 1)] public string Id;
        [DataMember(Order = 2)] public string Name;
        [DataMember(Order = 3)] public string Description;
        [DataMember(Order = 4)] public bool IsVirtualOrVpn;
        [DataMember(Order = 5)] public bool HasIPv6;
        [DataMember(Order = 6)] public bool Dhcp4;
        [DataMember(Order = 7)] public bool Dhcp6;
        [DataMember(Order = 8)] public string[] Servers4;
        [DataMember(Order = 9)] public string[] Servers6;
        // Modo DoH del adaptador (Windows 11); null si no hay o no se sabe.
        [DataMember(Order = 10, EmitDefaultValue = false)] public string DohMode;

        public AdapterDns Clone()
        {
            AdapterDns c = (AdapterDns)MemberwiseClone();
            c.Servers4 = Servers4 == null ? new string[0] : (string[])Servers4.Clone();
            c.Servers6 = Servers6 == null ? new string[0] : (string[])Servers6.Clone();
            return c;
        }
    }

    /// <summary>
    /// Acceso a los adaptadores de red. La implementación real está en el servicio; las
    /// pruebas usan una falsa y nunca tocan el DNS real.
    /// </summary>
    public interface INetworkConfig
    {
        IList<AdapterDns> Adapters();
        /// <summary>Pone servidores estáticos; null en v4 o v6 deja esa familia como está.</summary>
        void SetDns(string id, string[] v4, string[] v6);
        /// <summary>Vuelve a tomar el DNS por DHCP (IPv4 e IPv6).</summary>
        void SetDhcp(string id);
        /// <summary>
        /// Pone el modo DoH del adaptador. Con plantilla, registra antes la plantilla para los
        /// servidores actuales del adaptador; con null solo cambia el modo.
        /// </summary>
        void SetDoh(string id, string template, string mode);
        bool Resolves(string host);
        void FlushCache();
        bool SupportsDoh { get; }
    }

    /// <summary>
    /// Opcional: plantillas DoH registradas en Windows, para quitar al desactivar solo las
    /// que añadió ClamGuard y no las que trae Windows.
    /// </summary>
    public interface IDohTemplates
    {
        bool HasDohTemplate(string server);
        void RemoveDohTemplate(string server);
    }

    /// <summary>Copia de un adaptador protegido.</summary>
    [DataContract]
    public sealed class DnsBackupEntry
    {
        [DataMember(Order = 1)] public string Id;
        // Configuración previa a ClamGuard.
        [DataMember(Order = 2)] public AdapterDns Previous;
        // Cambiado por otro programa (VPN, el usuario): no se pisa ni se restaura.
        [DataMember(Order = 3)] public bool Modified;
        // ClamGuard cambió su modo DoH: se restaura Previous.DohMode.
        [DataMember(Order = 4)] public bool DohApplied;
    }

    /// <summary>Copia de seguridad del DNS (dns-backup.json).</summary>
    [DataContract]
    public sealed class DnsBackup
    {
        [DataMember(Order = 1)] public List<DnsBackupEntry> Entries = new List<DnsBackupEntry>();
        // Servidores cuya plantilla DoH registró ClamGuard (se quitan al desactivar).
        [DataMember(Order = 2)] public List<string> AddedDohServers = new List<string>();
        // Proveedor y direcciones aplicados (DnsProtection.ProviderKey): si cambian los
        // ajustes, el servicio vuelve a llamar a Enable en vez de a Reconcile.
        [DataMember(Order = 3, EmitDefaultValue = false)] public string AppliedKey;

        public DnsBackupEntry Find(string id)
        {
            if (Entries == null) return null;
            foreach (DnsBackupEntry e in Entries)
                if (e != null && string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase)) return e;
            return null;
        }

        [OnDeserialized]
        private void Fix(StreamingContext c)
        {
            if (Entries == null) Entries = new List<DnsBackupEntry>();
            if (AddedDohServers == null) AddedDohServers = new List<string>();
            Entries.RemoveAll(delegate (DnsBackupEntry e) { return e == null || string.IsNullOrEmpty(e.Id) || e.Previous == null; });
        }
    }

    public static class DnsBackupStore
    {
        public static string FilePath
        {
            get { return Path.Combine(AppPaths.DataDir, "dns-backup.json"); }
        }

        public static DnsBackup Load()
        {
            try
            {
                string file = FilePath;
                if (File.Exists(file))
                {
                    using (FileStream fs = File.OpenRead(file))
                    {
                        if (fs.Length > 0)
                        {
                            DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(DnsBackup));
                            DnsBackup b = ser.ReadObject(fs) as DnsBackup;
                            if (b != null) return b;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer la copia del DNS: " + ex.Message);
            }
            return new DnsBackup();
        }

        /// <summary>Guarda con escritura atómica; si la copia queda vacía, borra el archivo.</summary>
        public static void Save(DnsBackup backup)
        {
            string file = FilePath;
            if (backup == null || (backup.Entries.Count == 0 && backup.AddedDohServers.Count == 0))
            {
                try { if (File.Exists(file)) File.Delete(file); }
                catch (Exception ex) { AppLog.Warn("No se pudo borrar " + file + ": " + ex.Message); }
                return;
            }
            JsonStore.Save(file, backup);
        }

        /// <summary>
        /// Guarda y comprueba que la copia está en el disco y se puede leer con todas sus
        /// entradas (JsonStore.Save no avisa si falla la escritura). Devuelve false si no.
        /// </summary>
        public static bool SaveVerified(DnsBackup backup)
        {
            Save(backup);
            if (DnsProtection.IsEmpty(backup)) return true;
            try
            {
                if (!File.Exists(FilePath)) return false;
                DnsBackup disk = Load();
                foreach (DnsBackupEntry e in backup.Entries)
                    if (disk.Find(e.Id) == null) return false;
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>Lógica de la protección DNS, sin tocar el sistema (todo pasa por INetworkConfig).</summary>
    public static class DnsPlanner
    {
        public const string HealthHost = "www.microsoft.com";
        // Modo DoH «cifrado preferido» (con vuelta a DNS sin cifrar si falla).
        public const string DohPreferred = "preferred";

        private static readonly object Sync = new object();

        private static readonly string[] Markers = new string[]
        {
            "Hyper-V", "vEthernet", "WSL", "VirtualBox", "VMware", "WireGuard", "WAN Miniport",
            "OpenVPN", "Tailscale", "ZeroTier", "AnyConnect", "Fortinet"
        };
        // TAP y TUN como palabra: «TAP-Windows», «TUN adapter».
        private static readonly Regex TapTun = new Regex(@"\b(TAP|TUN)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static bool IsVirtualOrVpn(AdapterDns a)
        {
            if (a == null) return true;
            if (a.IsVirtualOrVpn) return true;
            string text = (a.Name ?? "") + " | " + (a.Description ?? "");
            foreach (string m in Markers)
                if (text.IndexOf(m, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return TapTun.IsMatch(text);
        }

        /// <summary>
        /// Activa la protección (o cambia de proveedor): guarda solo los adaptadores aún no
        /// guardados, aplica y comprueba la salud. Si falla, lo restaura todo.
        /// </summary>
        public static DnsResult Enable(INetworkConfig net, DnsProvider p, string customV4, string customV6, DnsBackup backup)
        {
            DnsProviderInfo info = DnsProviders.Get(p, customV4, customV6);
            if (info == null || net == null || backup == null) return DnsResult.InvalidProvider;
            lock (Sync)
            {
                List<AdapterDns> targets = new List<AdapterDns>();
                try
                {
                    foreach (AdapterDns a in net.Adapters())
                    {
                        if (a == null || string.IsNullOrEmpty(a.Id) || IsVirtualOrVpn(a)) continue;
                        DnsBackupEntry e = backup.Find(a.Id);
                        if (e == null)
                        {
                            e = new DnsBackupEntry();
                            e.Id = a.Id;
                            e.Previous = a.Clone();
                            backup.Entries.Add(e);
                        }
                        if (e.Modified) continue;
                        targets.Add(a);
                    }
                    // La copia se escribe (y se comprueba en el disco) antes de tocar nada: sin
                    // ella no se podría restaurar tras reiniciar o desinstalar.
                    if (!DnsBackupStore.SaveVerified(backup))
                    {
                        AppLog.Warn("Protección DNS: no se pudo guardar la copia del DNS en " + DnsBackupStore.FilePath + "; no se cambia nada.");
                        return DnsResult.Failed;
                    }
                    foreach (AdapterDns a in targets)
                        Apply(net, a, info, backup);
                    DnsBackupStore.Save(backup);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo aplicar la protección DNS: " + ex.Message);
                    RestoreAll(net, backup);
                    return DnsResult.Failed;
                }
                bool healthy;
                try
                {
                    net.FlushCache();
                    healthy = net.Resolves(HealthHost);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo comprobar el DNS: " + ex.Message);
                    healthy = false;
                }
                if (!healthy)
                {
                    AppLog.Warn("El DNS elegido no responde en esta red; se restaura el anterior.");
                    RestoreAll(net, backup);
                    return DnsResult.HealthFailed;
                }
                return DnsResult.Applied;
            }
        }

        /// <summary>
        /// Desactiva: restaura los adaptadores no modificados por otro programa, descarta los
        /// modificados, quita las plantillas DoH añadidas, vacía la caché y deja la copia vacía.
        /// </summary>
        public static void Disable(INetworkConfig net, DnsBackup backup)
        {
            if (net == null || backup == null) return;
            lock (Sync)
            {
                RestoreAll(net, backup);
            }
        }

        /// <summary>
        /// Lo llama el servicio cada 5 min y al cambiar la red con la opción activa: marca
        /// Modified a los adaptadores que otro programa haya cambiado, comprueba que el DNS
        /// elegido sigue resolviendo en la red actual y protege los adaptadores nuevos. Si los
        /// ya protegidos no resuelven (otra red que bloquea el proveedor), lo restaura todo y
        /// devuelve HealthFailed; si no, Applied.
        /// </summary>
        public static DnsResult Reconcile(INetworkConfig net, DnsProvider p, string customV4, string customV6, DnsBackup backup)
        {
            DnsProviderInfo info = DnsProviders.Get(p, customV4, customV6);
            if (info == null || net == null || backup == null) return DnsResult.InvalidProvider;
            lock (Sync)
            {
                bool changed = false;
                bool anyProtected = false;
                List<AdapterDns> fresh = new List<AdapterDns>();
                IList<AdapterDns> adapters;
                try { adapters = net.Adapters(); }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudieron leer los adaptadores de red: " + ex.Message);
                    return DnsResult.Applied;
                }
                foreach (AdapterDns a in adapters)
                {
                    if (a == null || string.IsNullOrEmpty(a.Id) || IsVirtualOrVpn(a)) continue;
                    DnsBackupEntry e = backup.Find(a.Id);
                    if (e == null)
                    {
                        fresh.Add(a);
                        continue;
                    }
                    if (e.Modified) continue;
                    if (!Matches(a, info, e))
                    {
                        e.Modified = true;
                        changed = true;
                        AppLog.Info("DNS: el adaptador " + a.Name + " lo ha cambiado otro programa; no se pisa.");
                    }
                    else
                    {
                        anyProtected = true;
                    }
                }
                // Un portátil protegido en casa puede llegar a una red que solo deja usar su
                // propio DNS: si el elegido ya no resuelve, se vuelve al anterior.
                if (anyProtected && !Healthy(net))
                {
                    AppLog.Warn("El DNS elegido no responde en esta red; se restaura el anterior.");
                    RestoreAll(net, backup);
                    return DnsResult.HealthFailed;
                }
                foreach (AdapterDns a in fresh)
                {
                    DnsBackupEntry e = new DnsBackupEntry();
                    e.Id = a.Id;
                    e.Previous = a.Clone();
                    backup.Entries.Add(e);
                    changed = true;
                }
                if (fresh.Count > 0 && !DnsBackupStore.SaveVerified(backup))
                {
                    // Sin copia en el disco no se toca el adaptador nuevo.
                    foreach (AdapterDns a in fresh) backup.Entries.Remove(backup.Find(a.Id));
                    AppLog.Warn("Protección DNS: no se pudo guardar la copia del DNS; no se protege el adaptador nuevo.");
                    fresh.Clear();
                }
                if (fresh.Count > 0)
                {
                    bool ok = true;
                    try
                    {
                        foreach (AdapterDns a in fresh) Apply(net, a, info, backup);
                        net.FlushCache();
                        ok = net.Resolves(HealthHost);
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("No se pudo proteger un adaptador nuevo: " + ex.Message);
                        ok = false;
                    }
                    if (!ok)
                    {
                        // Se deja como estaba y se marca para no reintentarlo cada 5 min.
                        foreach (AdapterDns a in fresh)
                        {
                            DnsBackupEntry e = backup.Find(a.Id);
                            // Si no se pudo restaurar, la copia se conserva sin marcar para que
                            // Disable (o la desinstalación) lo restaure después.
                            if (TryRestore(net, e)) e.Modified = true;
                        }
                        AppLog.Warn("El DNS elegido no responde en la red de un adaptador nuevo; se ha dejado como estaba.");
                    }
                }
                if (changed) DnsBackupStore.Save(backup);
                return DnsResult.Applied;
            }
        }

        // Comprobación de salud con un segundo intento: tras un cambio de red el adaptador
        // puede tardar unos segundos en tener conexión.
        private static bool Healthy(INetworkConfig net)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    net.FlushCache();
                    if (net.Resolves(HealthHost)) return true;
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo comprobar el DNS: " + ex.Message);
                }
            }
            return false;
        }

        // Pone los servidores del proveedor y, si se puede, DoH en modo preferido.
        private static void Apply(INetworkConfig net, AdapterDns a, DnsProviderInfo info, DnsBackup backup)
        {
            DnsBackupEntry e = backup.Find(a.Id);
            // Solo IPv6 si el adaptador ya lo tenía al guardar la copia: si no, la restauración
            // no lo devolvería y se quedaría con el DNS IPv6 del proveedor.
            bool v6Allowed = a.HasIPv6 && (e == null || e.Previous == null || e.Previous.HasIPv6);
            string[] v6 = (v6Allowed && info.V6 != null && info.V6.Length > 0) ? info.V6 : null;
            net.SetDns(a.Id, info.V4, v6);
            if (!DnsFeatures.DohEnabled || !net.SupportsDoh) return;
            if (info.DohTemplate == null)
            {
                // Personalizado: sin DoH. Si un proveedor anterior lo puso, se devuelve el modo previo.
                if (e != null && e.DohApplied)
                {
                    net.SetDoh(a.Id, null, e.Previous.DohMode);
                    e.DohApplied = false;
                }
                return;
            }
            IDohTemplates templates = net as IDohTemplates;
            if (templates != null)
            {
                List<string> servers = new List<string>(info.V4);
                if (v6 != null) servers.AddRange(v6);
                foreach (string s in servers)
                {
                    if (!templates.HasDohTemplate(s) && !ContainsIgnoreCase(backup.AddedDohServers, s))
                        backup.AddedDohServers.Add(s);
                }
            }
            net.SetDoh(a.Id, info.DohTemplate, DohPreferred);
            if (e != null) e.DohApplied = true;
        }

        // Restaura todo lo guardado; conserva las entradas que no se pudieron restaurar y las
        // de los adaptadores que no están (una base o un adaptador USB desenchufados): se
        // restauran cuando vuelvan, y la desinstalación los indica.
        private static void RestoreAll(INetworkConfig net, DnsBackup backup)
        {
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (AdapterDns a in net.Adapters())
                    if (a != null && a.Id != null) present.Add(a.Id);
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudieron leer los adaptadores de red: " + ex.Message);
                return;
            }
            List<DnsBackupEntry> keep = new List<DnsBackupEntry>();
            foreach (DnsBackupEntry e in backup.Entries)
            {
                // Modificado por otro programa: se deja como está y se descarta su copia.
                if (e.Modified) continue;
                // El adaptador no está ahora: sigue con el DNS de ClamGuard en el registro, así
                // que se conserva su copia para restaurarlo cuando vuelva.
                if (!present.Contains(e.Id))
                {
                    keep.Add(e);
                    continue;
                }
                if (!TryRestore(net, e)) keep.Add(e);
            }
            // Ya no hay ningún proveedor aplicado: al volver a activar se usa Enable.
            backup.AppliedKey = null;
            IDohTemplates templates = net as IDohTemplates;
            if (templates != null)
            {
                foreach (string s in backup.AddedDohServers)
                {
                    try { templates.RemoveDohTemplate(s); }
                    catch (Exception ex) { AppLog.Warn("No se pudo quitar la plantilla DoH de " + s + ": " + ex.Message); }
                }
            }
            backup.AddedDohServers.Clear();
            backup.Entries = keep;
            try { net.FlushCache(); }
            catch (Exception ex) { AppLog.Warn("No se pudo vaciar la caché DNS: " + ex.Message); }
            DnsBackupStore.Save(backup);
        }

        // DHCP a DHCP, estático a estático, y el modo DoH anterior.
        private static bool TryRestore(INetworkConfig net, DnsBackupEntry e)
        {
            AdapterDns p = e.Previous;
            try
            {
                string[] s4 = p.Servers4 ?? new string[0];
                string[] s6 = p.Servers6 ?? new string[0];
                if (!p.HasIPv6)
                {
                    if (p.Dhcp4) net.SetDhcp(e.Id);
                    else net.SetDns(e.Id, s4, null);
                }
                else if (p.Dhcp4 && p.Dhcp6) net.SetDhcp(e.Id);
                else if (p.Dhcp4) { net.SetDhcp(e.Id); net.SetDns(e.Id, null, s6); }
                else if (p.Dhcp6) { net.SetDhcp(e.Id); net.SetDns(e.Id, s4, null); }
                else net.SetDns(e.Id, s4, s6);
                if (e.DohApplied)
                {
                    net.SetDoh(e.Id, null, p.DohMode);
                    e.DohApplied = false;
                }
                return true;
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo restaurar el DNS de " + (p.Name ?? e.Id) + ": " + ex.Message);
                return false;
            }
        }

        // El IPv6 solo cuenta si el adaptador ya lo tenía al guardar la copia (ClamGuard no
        // pone DNS IPv6 en un adaptador que no lo tenía; que aparezca no es un cambio externo).
        private static bool Matches(AdapterDns a, DnsProviderInfo info, DnsBackupEntry e)
        {
            if (!SameSet(a.Servers4, info.V4)) return false;
            bool v6Ours = e == null || e.Previous == null || e.Previous.HasIPv6;
            if (v6Ours && a.HasIPv6 && info.V6 != null && info.V6.Length > 0 && !SameSet(a.Servers6, info.V6)) return false;
            return true;
        }

        private static bool SameSet(string[] x, string[] y)
        {
            x = x ?? new string[0];
            y = y ?? new string[0];
            if (x.Length != y.Length) return false;
            foreach (string s in x)
            {
                bool found = false;
                foreach (string t in y)
                    if (SameAddress(s, t)) { found = true; break; }
                if (!found) return false;
            }
            return true;
        }

        // Compara como direcciones IP; si alguna no se puede leer, como texto.
        private static bool SameAddress(string a, string b)
        {
            IPAddress x, y;
            if (a != null && b != null && IPAddress.TryParse(a.Trim(), out x) && IPAddress.TryParse(b.Trim(), out y))
                return x.Equals(y);
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        private static bool ContainsIgnoreCase(IEnumerable<string> list, string value)
        {
            foreach (string s in list)
                if (string.Equals(s, value, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }

    /// <summary>Estado de la protección DNS de un adaptador, para la interfaz.</summary>
    public enum DnsAdapterState { Protected, ProtectedEncrypted, Modified, Unavailable }

    public sealed class DnsAdapterStatus
    {
        public string Id;
        public string Name;
        public DnsAdapterState State;

        /// <summary>«Protegido», «Protegido (cifrado)», «Modificado por otro programa» o «No disponible».</summary>
        public string Text
        {
            get { return DnsProtection.StateText(State); }
        }
    }

    public sealed class DnsStatus
    {
        /// <summary>Hay una copia guardada: la protección está aplicada en algún adaptador.</summary>
        public bool Enabled;
        public List<DnsAdapterStatus> Adapters = new List<DnsAdapterStatus>();
    }

    /// <summary>
    /// La protección DNS en el servicio, la interfaz y la desinstalación: aplica los ajustes
    /// guardados con DnsPlanner. Las pruebas sustituyen NetworkFactory, EventSink y
    /// UninstallHook y nunca tocan los adaptadores reales.
    /// </summary>
    public static class DnsProtection
    {
        public const string HealthFailedEvent = "El DNS elegido no responde en esta red; se ha restaurado el anterior";
        public const string FailedEvent = "No se pudo aplicar el DNS elegido; se ha restaurado el anterior";
        public const string InvalidEvent = "Las direcciones del DNS personalizado no son válidas; se ha desactivado la protección DNS";

        private const string LockName = "dns";
        private static readonly TimeSpan LockTimeout = TimeSpan.FromMinutes(2);
        private static readonly object Sync = new object();

        /// <summary>
        /// Crea el acceso a los adaptadores. Con true incluye también los desconectados, para
        /// restaurarlos al desactivar o desinstalar (un cable desenchufado no pierde su copia).
        /// </summary>
        public static Func<bool, INetworkConfig> NetworkFactory = DefaultFactory;
        /// <summary>Aviso para el usuario: registro del residente y estado (RecordEvent).</summary>
        public static Action<string> EventSink = DefaultSink;
        /// <summary>Restauración al desinstalar; sustituible en las pruebas.</summary>
        public static Action<INetworkConfig> UninstallHook = DefaultUninstall;

        private static INetworkConfig DefaultFactory(bool includeInactive)
        {
            return new RealNetworkConfig(includeInactive);
        }

        private static void DefaultSink(string message)
        {
            RecordEvent(message);
        }

        /// <summary>
        /// Anota el aviso en el registro y en state.json (DnsEvent y su hora): la interfaz lo
        /// muestra en un globo de la bandeja (MainForm.CheckDnsNotification) y en la tarjeta
        /// Protección DNS de Ajustes.
        /// </summary>
        public static void RecordEvent(string message)
        {
            AppLog.Warn(message);
            StateStore.Mutate(delegate (AppState s)
            {
                s.DnsEvent = message;
                s.DnsEventUtc = AppState.ToUtc(DateTime.UtcNow);
            });
        }

        /// <summary>Último aviso de la protección DNS de las últimas 24 h, o null. Nunca lanza.</summary>
        public static string RecentEvent()
        {
            try
            {
                AppState state = StateStore.Load();
                if (string.IsNullOrEmpty(state.DnsEvent)) return null;
                DateTime? when = AppState.ParseUtc(state.DnsEventUtc);
                if (!when.HasValue || DateTime.UtcNow - when.Value > TimeSpan.FromHours(24)) return null;
                return state.DnsEvent;
            }
            catch
            {
                return null;
            }
        }

        // Tras aplicarse bien, el aviso anterior ya no vale.
        private static void ClearEvent()
        {
            if (string.IsNullOrEmpty(StateStore.Load().DnsEvent)) return;
            StateStore.Mutate(delegate (AppState s)
            {
                s.DnsEvent = null;
                s.DnsEventUtc = null;
            });
        }

        // Para no repetir en el registro cada 5 min lo que sigue sin restaurar.
        private static string _lastLeftover;

        private static void DefaultUninstall(INetworkConfig net)
        {
            DnsBackup backup = DnsBackupStore.Load();
            if (IsEmpty(backup)) return;
            DnsPlanner.Disable(net, backup);
        }

        public static bool IsEmpty(DnsBackup backup)
        {
            return backup == null || (backup.Entries.Count == 0 && backup.AddedDohServers.Count == 0);
        }

        public static DnsProvider ParseProvider(string value)
        {
            string v = (value ?? string.Empty).Trim();
            if (string.Equals(v, "adguard", StringComparison.OrdinalIgnoreCase)) return DnsProvider.AdGuard;
            if (string.Equals(v, "custom", StringComparison.OrdinalIgnoreCase)) return DnsProvider.Custom;
            return DnsProvider.Cloudflare;
        }

        /// <summary>Proveedor y direcciones de los ajustes; null si Personalizado no es válido.</summary>
        public static string ProviderKey(AppSettings settings)
        {
            if (settings == null) return null;
            DnsProvider p = ParseProvider(settings.DnsProvider);
            DnsProviderInfo info = DnsProviders.Get(p, settings.DnsCustomV4, settings.DnsCustomV6);
            if (info == null) return null;
            return p.ToString() + "|" + string.Join(",", info.V4 ?? new string[0]) + "|" + string.Join(",", info.V6 ?? new string[0]);
        }

        public static string StateText(DnsAdapterState state)
        {
            switch (state)
            {
                case DnsAdapterState.Protected: return "Protegido";
                case DnsAdapterState.ProtectedEncrypted: return "Protegido (cifrado)";
                case DnsAdapterState.Modified: return "Modificado por otro programa";
                default: return "No disponible";
            }
        }

        /// <summary>
        /// Aplica los ajustes guardados (los lee del disco en cada llamada). Desactivada:
        /// restaura lo que quede en la copia. Activada sin copia o con otro proveedor: Enable;
        /// si falla, apaga la opción, la guarda y avisa. Si no: Reconcile, y si el DNS elegido
        /// ya no resuelve en la red actual, lo mismo que con HealthFailed. Devuelve el
        /// resultado de Enable, HealthFailed de Reconcile o null. Puede lanzar: el servicio usa
        /// DnsServiceWorker.RunOnce, que nunca lanza.
        /// </summary>
        public static DnsResult? Apply()
        {
            lock (Sync)
            {
                DataLock fileLock = DataLock.Acquire(LockName, LockTimeout);
                if (fileLock == null)
                {
                    AppLog.Warn("Protección DNS: otra operación sigue en curso; se reintentará.");
                    return null;
                }
                try
                {
                    AppSettings settings = AppSettings.Load();
                    DnsBackup backup = DnsBackupStore.Load();
                    if (!settings.DnsProtectionEnabled)
                    {
                        if (!IsEmpty(backup))
                        {
                            DnsPlanner.Disable(NetworkFactory(true), backup);
                            if (IsEmpty(backup))
                            {
                                AppLog.Ok("Protección DNS desactivada: DNS anterior restaurado.");
                                _lastLeftover = null;
                            }
                            else
                            {
                                string left = LeftoverText(backup);
                                if (!string.Equals(left, _lastLeftover, StringComparison.Ordinal))
                                    AppLog.Warn("Protección DNS: " + left + " sin restaurar (o desconectado); se reintentará.");
                                _lastLeftover = left;
                            }
                        }
                        return null;
                    }

                    DnsProvider p = ParseProvider(settings.DnsProvider);
                    string key = ProviderKey(settings);
                    if (key == null)
                    {
                        if (!IsEmpty(backup)) DnsPlanner.Disable(NetworkFactory(true), backup);
                        TurnOff(InvalidEvent);
                        return DnsResult.InvalidProvider;
                    }

                    if (backup.Entries.Count == 0 || !string.Equals(backup.AppliedKey, key, StringComparison.Ordinal))
                    {
                        // Con copia (cambio de proveedor), también los adaptadores desconectados ya
                        // protegidos: si no, se quedarían con el proveedor anterior y, si falla la
                        // comprobación, RestoreAll descartaría su copia sin restaurarlos.
                        DnsResult r = DnsPlanner.Enable(NetworkFactory(!IsEmpty(backup)), p, settings.DnsCustomV4, settings.DnsCustomV6, backup);
                        if (r == DnsResult.Applied)
                        {
                            backup.AppliedKey = key;
                            DnsBackupStore.Save(backup);
                            AppLog.Ok("Protección DNS aplicada (" + p.ToString() + ").");
                            ClearEvent();
                        }
                        else
                        {
                            // Sin esto, la siguiente comprobación volvería a aplicarlo todo.
                            TurnOff(r == DnsResult.HealthFailed ? HealthFailedEvent : r == DnsResult.InvalidProvider ? InvalidEvent : FailedEvent);
                        }
                        return r;
                    }

                    DnsResult rr = DnsPlanner.Reconcile(NetworkFactory(false), p, settings.DnsCustomV4, settings.DnsCustomV6, backup);
                    if (rr == DnsResult.HealthFailed)
                    {
                        // También los adaptadores desconectados que siguen en la copia.
                        if (!IsEmpty(backup)) DnsPlanner.Disable(NetworkFactory(true), backup);
                        TurnOff(HealthFailedEvent);
                        return rr;
                    }
                    return null;
                }
                finally
                {
                    fileLock.Dispose();
                }
            }
        }

        // Apaga la opción en settings.json (recién leído, para no pisar otros cambios) y avisa.
        private static void TurnOff(string message)
        {
            try
            {
                AppSettings fresh = AppSettings.Load();
                if (fresh.DnsProtectionEnabled)
                {
                    fresh.DnsProtectionEnabled = false;
                    fresh.Save();
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS: no se pudo guardar la configuración: " + ex.Message);
            }
            try { EventSink(message); }
            catch (Exception ex) { AppLog.Warn(message + " (" + ex.Message + ")"); }
        }

        /// <summary>
        /// Desinstalación: apaga la opción (para que el servicio, aún en marcha, no lo vuelva a
        /// aplicar) y llama a UninstallHook. Devuelve null si no había copia; si no, lo que
        /// quedó sin restaurar (vacío si se restauró todo).
        /// </summary>
        public static DnsBackup RestoreForUninstall()
        {
            lock (Sync)
            {
                DataLock fileLock = DataLock.Acquire(LockName, LockTimeout);
                try
                {
                    try
                    {
                        AppSettings settings = AppSettings.Load();
                        if (settings.DnsProtectionEnabled)
                        {
                            settings.DnsProtectionEnabled = false;
                            settings.Save();
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Protección DNS: no se pudo guardar la configuración: " + ex.Message);
                    }
                    if (IsEmpty(DnsBackupStore.Load())) return null;
                    UninstallHook(NetworkFactory(true));
                    DnsBackup left = DnsBackupStore.Load();
                    if (!IsEmpty(left)) AppLog.Warn("Protección DNS: " + LeftoverText(left) + " sin restaurar al desinstalar.");
                    return left;
                }
                finally
                {
                    if (fileLock != null) fileLock.Dispose();
                }
            }
        }

        /// <summary>Adaptadores que siguen en la copia y su DNS anterior: «Wi-Fi (DHCP), Ethernet (192.168.1.1)».</summary>
        public static string LeftoverText(DnsBackup backup)
        {
            List<string> parts = new List<string>();
            if (backup == null) return string.Empty;
            foreach (DnsBackupEntry e in backup.Entries)
            {
                AdapterDns p = e.Previous;
                string name = string.IsNullOrEmpty(p.Name) ? e.Id : p.Name;
                List<string> servers = new List<string>();
                if (p.Dhcp4) servers.Add("DHCP");
                else servers.AddRange(p.Servers4 ?? new string[0]);
                if (p.HasIPv6 && !p.Dhcp6) servers.AddRange(p.Servers6 ?? new string[0]);
                parts.Add(name + " (" + (servers.Count == 0 ? "-" : string.Join(", ", servers.ToArray())) + ")");
            }
            return string.Join(", ", parts.ToArray());
        }

        /// <summary>Estado por adaptador para Ajustes: lee la copia y los adaptadores. Nunca lanza.</summary>
        public static DnsStatus CurrentStatus()
        {
            DnsStatus status = new DnsStatus();
            try
            {
                DnsBackup backup = DnsBackupStore.Load();
                if (backup.Entries.Count == 0) return status;
                status.Enabled = true;
                Dictionary<string, AdapterDns> present = new Dictionary<string, AdapterDns>(StringComparer.OrdinalIgnoreCase);
                foreach (AdapterDns a in NetworkFactory(true).Adapters())
                    if (a != null && !string.IsNullOrEmpty(a.Id)) present[a.Id] = a;
                foreach (DnsBackupEntry e in backup.Entries)
                {
                    AdapterDns live;
                    present.TryGetValue(e.Id, out live);
                    DnsAdapterStatus s = new DnsAdapterStatus();
                    s.Id = e.Id;
                    s.Name = live != null ? live.Name : e.Previous.Name;
                    if (e.Modified) s.State = DnsAdapterState.Modified;
                    else if (live == null) s.State = DnsAdapterState.Unavailable;
                    else s.State = e.DohApplied ? DnsAdapterState.ProtectedEncrypted : DnsAdapterState.Protected;
                    status.Adapters.Add(s);
                }
                // Adaptadores aún sin proteger (el servicio los verá en su próxima comprobación).
                foreach (AdapterDns a in present.Values)
                {
                    if (backup.Find(a.Id) != null || DnsPlanner.IsVirtualOrVpn(a)) continue;
                    DnsAdapterStatus s = new DnsAdapterStatus();
                    s.Id = a.Id;
                    s.Name = a.Name;
                    s.State = DnsAdapterState.Unavailable;
                    status.Adapters.Add(s);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS: no se pudo leer el estado: " + ex.Message);
            }
            return status;
        }
    }

    /// <summary>
    /// Hilo DNS del servicio: aplica los ajustes al arrancar, cada 5 minutos, al cambiar la
    /// red (NetworkChange.NetworkAddressChanged) y cuando el supervisor recarga los ajustes.
    /// </summary>
    public sealed class DnsServiceWorker
    {
        public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
        // Tras un aviso de la red se espera a que se calme (llegan varios seguidos).
        private static readonly TimeSpan Settle = TimeSpan.FromSeconds(3);

        private readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private CancellationToken _token;
        private Thread _thread;
        private NetworkAddressChangedEventHandler _onNetwork;

        public void Start(CancellationToken token)
        {
            _token = token;
            _onNetwork = delegate { Wake(); };
            try { NetworkChange.NetworkAddressChanged += _onNetwork; }
            catch (Exception ex) { AppLog.Warn("Protección DNS: sin avisos de cambio de red: " + ex.Message); }
            _thread = new Thread(Loop);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard DNS";
            _thread.Start();
        }

        public void Wake()
        {
            try { _wake.Set(); } catch { }
        }

        public void Stop(TimeSpan wait)
        {
            try { if (_onNetwork != null) NetworkChange.NetworkAddressChanged -= _onNetwork; } catch { }
            Wake();
            try { if (_thread != null) _thread.Join(wait); } catch { }
        }

        /// <summary>Una pasada de DnsProtection.Apply. Nunca lanza.</summary>
        public DnsResult? RunOnce()
        {
            try
            {
                return DnsProtection.Apply();
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS: " + ex.Message);
                return null;
            }
        }

        private void Loop()
        {
            try
            {
                RunOnce();
                while (!_token.IsCancellationRequested)
                {
                    int i = WaitHandle.WaitAny(new WaitHandle[] { _token.WaitHandle, _wake }, Interval);
                    if (i == 0 || _token.IsCancellationRequested) break;
                    if (i == 1)
                    {
                        if (_token.WaitHandle.WaitOne(Settle)) break;
                        _wake.Reset();
                    }
                    RunOnce();
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS detenida: " + ex.Message);
            }
        }
    }

    /// <summary>
    /// Adaptadores reales. Lee con System.Net.NetworkInformation y el registro (si el DNS es
    /// estático o por DHCP) y cambia el DNS con netsh (IPv4 e IPv6 con el mismo mecanismo,
    /// y «source=dhcp» devuelve exactamente al DHCP). DoH (Windows 11, build 22000 o
    /// posterior): plantilla con «netsh dns add encryption» y modo por adaptador en
    /// Dnscache\InterfaceSpecificParameters. Solo la usa el servicio: nunca en las pruebas.
    /// </summary>
    public sealed class RealNetworkConfig : INetworkConfig, IDohTemplates
    {
        private const int NetshTimeoutMs = 30000;
        private const string Tcpip4Root = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
        private const string Tcpip6Root = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\";
        private const string DohRoot = @"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\";
        // «Cifrado preferido»: plantilla automática (0x1) con vuelta a DNS sin cifrar (0x10).
        public const long DohFlagsPreferred = 0x11;

        private readonly bool _includeInactive;
        private bool? _supportsDoh;

        public RealNetworkConfig() : this(false) { }

        /// <summary>Con includeInactive también los adaptadores desconectados (para restaurar).</summary>
        public RealNetworkConfig(bool includeInactive)
        {
            _includeInactive = includeInactive;
        }

        public bool SupportsDoh
        {
            get
            {
                // DoH sin comprobar en Windows 11: desactivado en 1.5.0 (DnsFeatures).
                if (!DnsFeatures.DohEnabled) return false;
                if (!_supportsDoh.HasValue) _supportsDoh = WindowsBuild() >= 22000;
                return _supportsDoh.Value;
            }
        }

        /// <summary>Número de compilación real (Environment.OSVersion se queda en 9200 sin manifiesto).</summary>
        public static int WindowsBuild()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    object v = k == null ? null : k.GetValue("CurrentBuildNumber");
                    int build;
                    if (v != null && int.TryParse(v.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out build)) return build;
                }
            }
            catch
            {
            }
            return Environment.OSVersion.Version.Build;
        }

        /// <summary>
        /// Adaptadores conectados (y, con includeInactive, también los desconectados), sin
        /// bucle local ni túneles. Los PPP se marcan como VPN; DnsPlanner reconoce el resto por
        /// nombre y descripción.
        /// </summary>
        public IList<AdapterDns> Adapters()
        {
            List<AdapterDns> list = new List<AdapterDns>();
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (!Eligible(ni)) continue;
                AdapterDns a = Read(ni);
                if (a != null) list.Add(a);
            }
            return list;
        }

        private bool Eligible(NetworkInterface ni)
        {
            try
            {
                NetworkInterfaceType t = ni.NetworkInterfaceType;
                if (t == NetworkInterfaceType.Loopback || t == NetworkInterfaceType.Tunnel) return false;
                if (!ni.Supports(NetworkInterfaceComponent.IPv4)) return false;
                OperationalStatus st = ni.OperationalStatus;
                if (st == OperationalStatus.Up) return true;
                return _includeInactive && st != OperationalStatus.NotPresent;
            }
            catch
            {
                return false;
            }
        }

        private AdapterDns Read(NetworkInterface ni)
        {
            try
            {
                AdapterDns a = new AdapterDns();
                a.Id = ni.Id;
                a.Name = ni.Name;
                a.Description = ni.Description;
                a.IsVirtualOrVpn = ni.NetworkInterfaceType == NetworkInterfaceType.Ppp;
                a.HasIPv6 = Ipv6Index(ni) >= 0;
                string[] static4 = ReadStatic(Tcpip4Root + ni.Id);
                string[] static6 = ReadStatic(Tcpip6Root + ni.Id);
                a.Dhcp4 = static4.Length == 0;
                a.Dhcp6 = static6.Length == 0;
                List<string> l4 = new List<string>();
                List<string> l6 = new List<string>();
                foreach (IPAddress ip in ni.GetIPProperties().DnsAddresses)
                {
                    string s = Canon(ip);
                    if (ip.AddressFamily == AddressFamily.InterNetwork) l4.Add(s);
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6) l6.Add(s);
                }
                a.Servers4 = a.Dhcp4 ? l4.ToArray() : static4;
                a.Servers6 = a.Dhcp6 ? l6.ToArray() : static6;
                if (SupportsDoh) a.DohMode = ReadDohMode(ni.Id);
                return a;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS: no se pudo leer el adaptador " + ni.Name + ": " + ex.Message);
                return null;
            }
        }

        // Sin el «%índice» de las direcciones de enlace local.
        private static string Canon(IPAddress ip)
        {
            string s = ip.ToString();
            int pct = s.IndexOf('%');
            return pct >= 0 ? s.Substring(0, pct) : s;
        }

        // Servidores estáticos (NameServer); vacío si el DNS llega por DHCP.
        private static string[] ReadStatic(string keyPath)
        {
            List<string> result = new List<string>();
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(keyPath))
            {
                object v = k == null ? null : k.GetValue("NameServer");
                string text = v as string;
                if (string.IsNullOrEmpty(text)) return result.ToArray();
                foreach (string raw in text.Split(new char[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    IPAddress ip;
                    if (IPAddress.TryParse(raw.Trim(), out ip)) result.Add(Canon(ip));
                }
            }
            return result.ToArray();
        }

        private static int Ipv4Index(NetworkInterface ni)
        {
            try
            {
                IPv4InterfaceProperties p = ni.GetIPProperties().GetIPv4Properties();
                return p == null ? -1 : p.Index;
            }
            catch
            {
                return -1;
            }
        }

        private static int Ipv6Index(NetworkInterface ni)
        {
            try
            {
                if (!ni.Supports(NetworkInterfaceComponent.IPv6)) return -1;
                IPv6InterfaceProperties p = ni.GetIPProperties().GetIPv6Properties();
                return p == null ? -1 : p.Index;
            }
            catch
            {
                return -1;
            }
        }

        private static NetworkInterface Find(string id)
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                if (string.Equals(ni.Id, id, StringComparison.OrdinalIgnoreCase)) return ni;
            throw new InvalidOperationException("El adaptador " + id + " ya no existe.");
        }

        public void SetDns(string id, string[] v4, string[] v6)
        {
            NetworkInterface ni = Find(id);
            if (v4 != null) SetServers("ipv4", Ipv4Index(ni), v4);
            if (v6 != null)
            {
                int i6 = Ipv6Index(ni);
                if (i6 >= 0) SetServers("ipv6", i6, v6);
                else if (v6.Length > 0) AppLog.Warn("Protección DNS: " + ni.Name + " ya no tiene IPv6; se deja su DNS IPv6.");
            }
        }

        public void SetDhcp(string id)
        {
            NetworkInterface ni = Find(id);
            int i4 = Ipv4Index(ni);
            if (i4 < 0) throw new InvalidOperationException("El adaptador " + ni.Name + " no tiene IPv4.");
            Netsh("interface ipv4 set dnsservers name=" + Num(i4) + " source=dhcp", true);
            int i6 = Ipv6Index(ni);
            if (i6 >= 0) Netsh("interface ipv6 set dnsservers name=" + Num(i6) + " source=dhcp", true);
        }

        private static void SetServers(string family, int index, string[] servers)
        {
            if (index < 0) throw new InvalidOperationException("El adaptador no tiene " + family + ".");
            string name = Num(index);
            if (servers.Length == 0)
            {
                Netsh("interface " + family + " set dnsservers name=" + name + " source=static address=none register=primary validate=no", true);
                return;
            }
            Netsh("interface " + family + " set dnsservers name=" + name + " source=static address=" + Addr(servers[0]) + " register=primary validate=no", true);
            for (int i = 1; i < servers.Length; i++)
                Netsh("interface " + family + " add dnsservers name=" + name + " address=" + Addr(servers[i]) + " index=" + Num(i + 1) + " validate=no", true);
        }

        /// <summary>
        /// Con plantilla: la registra (si Windows no la tiene) para los servidores actuales del
        /// adaptador. Después pone el modo: DnsPlanner.DohPreferred es «cifrado preferido» en
        /// esos servidores; otro valor es un modo leído antes (ReadDohMode) que se repone tal
        /// cual, y null quita el modo del adaptador.
        /// </summary>
        public void SetDoh(string id, string template, string mode)
        {
            NetworkInterface ni = Find(id);
            List<string> servers = new List<string>(ReadStatic(Tcpip4Root + ni.Id));
            servers.AddRange(ReadStatic(Tcpip6Root + ni.Id));
            if (template != null)
            {
                Uri uri;
                if (!Uri.TryCreate(template, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps ||
                    template.IndexOfAny(new char[] { ' ', '"', '\t' }) >= 0)
                    throw new ArgumentException("Plantilla DoH no válida: " + template);
                foreach (string s in servers)
                {
                    if (HasDohTemplate(s)) continue;
                    Netsh("dns add encryption server=" + Addr(s) + " dohtemplate=" + template + " autoupgrade=yes udpfallback=no", true);
                }
            }
            if (string.Equals(mode, DnsPlanner.DohPreferred, StringComparison.Ordinal))
            {
                foreach (string s in servers)
                {
                    using (RegistryKey k = Registry.LocalMachine.CreateSubKey(DohServerKey(ni.Id, s)))
                        k.SetValue("DohFlags", DohFlagsPreferred, RegistryValueKind.QWord);
                }
                return;
            }
            WriteDohMode(ni.Id, mode);
        }

        private static string DohServerKey(string id, string server)
        {
            IPAddress ip = IPAddress.Parse(server);
            string kind = ip.AddressFamily == AddressFamily.InterNetworkV6 ? "Doh6" : "Doh";
            return DohRoot + id + @"\DohInterfaceSettings\" + kind + @"\" + Canon(ip);
        }

        /// <summary>
        /// Modo DoH del adaptador: «Doh/ip=flags[=plantilla]» separados por «;», o null si no
        /// hay ninguno.
        /// </summary>
        private static string ReadDohMode(string id)
        {
            List<string> parts = new List<string>();
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(DohRoot + id + @"\DohInterfaceSettings"))
            {
                if (root == null) return null;
                foreach (string kind in new string[] { "Doh", "Doh6" })
                {
                    using (RegistryKey k = root.OpenSubKey(kind))
                    {
                        if (k == null) continue;
                        foreach (string server in k.GetSubKeyNames())
                        {
                            using (RegistryKey sk = k.OpenSubKey(server))
                            {
                                if (sk == null) continue;
                                object flags = sk.GetValue("DohFlags");
                                if (flags == null) continue;
                                string entry = kind + "/" + server + "=" + Convert.ToInt64(flags, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);
                                string template = sk.GetValue("DohTemplate") as string;
                                if (!string.IsNullOrEmpty(template)) entry += "=" + template;
                                parts.Add(entry);
                            }
                        }
                    }
                }
            }
            return parts.Count == 0 ? null : string.Join(";", parts.ToArray());
        }

        private static void WriteDohMode(string id, string mode)
        {
            string settingsKey = DohRoot + id + @"\DohInterfaceSettings";
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(settingsKey, true))
            {
                if (root != null)
                {
                    root.DeleteSubKeyTree("Doh", false);
                    root.DeleteSubKeyTree("Doh6", false);
                }
            }
            if (string.IsNullOrEmpty(mode)) return;
            foreach (string entry in mode.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string[] p = entry.Split(new char[] { '=' }, 3);
                int slash = p[0].IndexOf('/');
                if (p.Length < 2 || slash <= 0) continue;
                string kind = p[0].Substring(0, slash);
                string server = p[0].Substring(slash + 1);
                long flags;
                IPAddress ip;
                if ((kind != "Doh" && kind != "Doh6") || !IPAddress.TryParse(server, out ip) ||
                    !long.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out flags)) continue;
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(settingsKey + @"\" + kind + @"\" + server))
                {
                    k.SetValue("DohFlags", flags, RegistryValueKind.QWord);
                    if (p.Length > 2 && p[2].Length > 0) k.SetValue("DohTemplate", p[2], RegistryValueKind.String);
                }
            }
        }

        public bool HasDohTemplate(string server)
        {
            ProcessResult r = Netsh("dns show encryption server=" + Addr(server), false);
            return !r.TimedOut && r.ExitCode == 0 && r.Output.IndexOf("https://", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public void RemoveDohTemplate(string server)
        {
            Netsh("dns delete encryption server=" + Addr(server), true);
        }

        /// <summary>Comprobación de salud: hasta 3 intentos de 5 s.</summary>
        public bool Resolves(string host)
        {
            for (int i = 0; i < 3; i++)
            {
                try
                {
                    Task<IPAddress[]> t = Dns.GetHostAddressesAsync(host);
                    if (t.Wait(TimeSpan.FromSeconds(5)) && t.Result != null && t.Result.Length > 0) return true;
                }
                catch
                {
                }
                Thread.Sleep(1000);
            }
            return false;
        }

        public void FlushCache()
        {
            ProcessResult r = Proc.Run(SystemTools.Resolve("ipconfig.exe"), "/flushdns", null, 15000, CancellationToken.None);
            if (r.TimedOut || r.ExitCode != 0) AppLog.Warn("Protección DNS: no se pudo vaciar la caché DNS (" + r.ExitCode + ").");
        }

        private static ProcessResult Netsh(string arguments, bool check)
        {
            ProcessResult r = Proc.Run(SystemTools.Resolve("netsh.exe"), arguments, null, NetshTimeoutMs, CancellationToken.None);
            if (check && (r.TimedOut || r.ExitCode != 0))
                throw new InvalidOperationException("netsh " + arguments + ": " + ((r.Output ?? "") + " " + (r.Error ?? "")).Trim());
            return r;
        }

        // Solo direcciones IP válidas en la línea de netsh, en forma canónica.
        private static string Addr(string server)
        {
            IPAddress ip;
            if (server == null || !IPAddress.TryParse(server.Trim(), out ip))
                throw new ArgumentException("Dirección DNS no válida: " + server);
            return Canon(ip);
        }

        private static string Num(int n)
        {
            return n.ToString(CultureInfo.InvariantCulture);
        }
    }
}
