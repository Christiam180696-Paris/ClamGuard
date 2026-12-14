using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text.RegularExpressions;

namespace ClamGuard
{
    /// <summary>Proveedor de la protección DNS.</summary>
    public enum DnsProvider { Cloudflare, AdGuard, Custom }

    /// <summary>Resultado de activar la protección DNS.</summary>
    public enum DnsResult { Applied, HealthFailed, Failed, InvalidProvider }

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
                    // La copia se escribe antes de tocar nada.
                    DnsBackupStore.Save(backup);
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
        /// Lo llama el servicio cada 5 min con la opción activa: protege los adaptadores
        /// nuevos y marca Modified a los que otro programa haya cambiado.
        /// </summary>
        public static void Reconcile(INetworkConfig net, DnsProvider p, string customV4, string customV6, DnsBackup backup)
        {
            DnsProviderInfo info = DnsProviders.Get(p, customV4, customV6);
            if (info == null || net == null || backup == null) return;
            lock (Sync)
            {
                bool changed = false;
                List<AdapterDns> fresh = new List<AdapterDns>();
                IList<AdapterDns> adapters;
                try { adapters = net.Adapters(); }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudieron leer los adaptadores de red: " + ex.Message);
                    return;
                }
                foreach (AdapterDns a in adapters)
                {
                    if (a == null || string.IsNullOrEmpty(a.Id) || IsVirtualOrVpn(a)) continue;
                    DnsBackupEntry e = backup.Find(a.Id);
                    if (e == null)
                    {
                        e = new DnsBackupEntry();
                        e.Id = a.Id;
                        e.Previous = a.Clone();
                        backup.Entries.Add(e);
                        fresh.Add(a);
                        changed = true;
                        continue;
                    }
                    if (e.Modified) continue;
                    if (!Matches(a, info))
                    {
                        e.Modified = true;
                        changed = true;
                        AppLog.Info("DNS: el adaptador " + a.Name + " lo ha cambiado otro programa; no se pisa.");
                    }
                }
                if (fresh.Count > 0)
                {
                    DnsBackupStore.Save(backup);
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
            }
        }

        // Pone los servidores del proveedor y, si se puede, DoH en modo preferido.
        private static void Apply(INetworkConfig net, AdapterDns a, DnsProviderInfo info, DnsBackup backup)
        {
            string[] v6 = (a.HasIPv6 && info.V6 != null && info.V6.Length > 0) ? info.V6 : null;
            net.SetDns(a.Id, info.V4, v6);
            DnsBackupEntry e = backup.Find(a.Id);
            if (!net.SupportsDoh) return;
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

        // Restaura todo lo guardado; conserva solo las entradas que no se pudieron restaurar.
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
                // El adaptador ya no existe: no hay nada que restaurar.
                if (!present.Contains(e.Id)) continue;
                if (!TryRestore(net, e)) keep.Add(e);
            }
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

        private static bool Matches(AdapterDns a, DnsProviderInfo info)
        {
            if (!SameSet(a.Servers4, info.V4)) return false;
            if (a.HasIPv6 && info.V6 != null && info.V6.Length > 0 && !SameSet(a.Servers6, info.V6)) return false;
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
}
