using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    public sealed class UpdateInfo
    {
        public string Version = string.Empty;
        public string TagName = string.Empty;
        public string DownloadUrl = string.Empty;
        public string AssetName = string.Empty;
        public string Sha256 = string.Empty;
        public long Size;
        public string ReleaseUrl = string.Empty;
        public string Notes = string.Empty;

        public bool CanVerify { get { return !string.IsNullOrEmpty(DownloadUrl) && Sha256.Length == 64; } }
    }

    [DataContract]
    public sealed class ClamGuardRelease
    {
        [DataMember(Name = "tag_name")] public string TagName;
        [DataMember(Name = "html_url")] public string HtmlUrl;
        [DataMember(Name = "body")] public string Body;
        [DataMember(Name = "draft")] public bool Draft;
        [DataMember(Name = "prerelease")] public bool Prerelease;
        [DataMember(Name = "assets")] public List<GitHubAsset> Assets;
    }

    public static class UpdateChecker
    {
        private const string Repo = "davidcasascompetenciadigital-prog/ClamGuard";
        private const string ApiUrl = "https://api.github.com/repos/" + Repo + "/releases/latest";
        private const string AllowedPrefix = "https://github.com/" + Repo + "/";
        private const long MaxDownloadBytes = 100L * 1024 * 1024;

        public static UpdateInfo Check()
        {
            try
            {
                string json;
                using (WebClient wc = new WebClient())
                {
                    wc.Headers.Add("User-Agent", "ClamGuard/" + AppPaths.ProductVersion);
                    wc.Headers.Add("Accept", "application/vnd.github+json");
                    wc.Encoding = Encoding.UTF8;
                    json = wc.DownloadString(ApiUrl);
                }

                ClamGuardRelease release;
                DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(ClamGuardRelease));
                using (MemoryStream ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                    release = (ClamGuardRelease)ser.ReadObject(ms);
                if (release == null || release.Draft || release.Prerelease) return null;

                UpdateInfo info = new UpdateInfo();
                info.TagName = release.TagName ?? string.Empty;
                info.Version = info.TagName.TrimStart('v', 'V');
                info.ReleaseUrl = IsAllowedUrl(release.HtmlUrl) ? release.HtmlUrl : AllowedPrefix + "releases";
                info.Notes = release.Body ?? string.Empty;
                if (info.Notes.Length > 1500) info.Notes = info.Notes.Substring(0, 1500) + "…";

                GitHubAsset asset = PickAsset(release.Assets, ".zip");
                if (asset == null) asset = PickAsset(release.Assets, ".exe");
                if (asset != null)
                {
                    info.DownloadUrl = asset.DownloadUrl;
                    info.AssetName = Path.GetFileName(new Uri(asset.DownloadUrl).AbsolutePath);
                    info.Size = asset.Size;
                    string digest = asset.Digest ?? string.Empty;
                    if (digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                        info.Sha256 = digest.Substring(7).Trim().ToLowerInvariant();
                }

                if (string.IsNullOrEmpty(info.Version)) return null;
                if (!IsNewer(info.Version, AppPaths.ProductVersion)) return null;
                return info;
            }
            catch
            {
                return null;
            }
        }

        private static GitHubAsset PickAsset(List<GitHubAsset> assets, string ext)
        {
            if (assets == null) return null;
            for (int i = 0; i < assets.Count; i++)
            {
                GitHubAsset a = assets[i];
                if (a == null || string.IsNullOrEmpty(a.DownloadUrl)) continue;
                if (!IsAllowedUrl(a.DownloadUrl)) continue;
                if (a.DownloadUrl.EndsWith(ext, StringComparison.OrdinalIgnoreCase)) return a;
            }
            return null;
        }

        /// <summary>
        /// Solo se aceptan enlaces https al repositorio oficial de ClamGuard.
        /// </summary>
        public static bool IsAllowedUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) return false;
            if (uri.Scheme != Uri.UriSchemeHttps) return false;
            return url.StartsWith(AllowedPrefix, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Descarga el paquete de la nueva versión y comprueba su SHA-256 con el
        /// publicado por GitHub. Si no coincide, el archivo se borra.
        /// </summary>
        public static string DownloadVerified(UpdateInfo info, CancellationToken token, out string error)
        {
            error = string.Empty;
            if (info == null || !info.CanVerify)
            {
                error = "GitHub no publicó un hash SHA-256 para este paquete; no se puede verificar.";
                return null;
            }
            if (!IsAllowedUrl(info.DownloadUrl))
            {
                error = "El enlace de descarga no pertenece al repositorio oficial.";
                return null;
            }
            if (info.Size > MaxDownloadBytes)
            {
                error = "El paquete es demasiado grande.";
                return null;
            }

            string name = info.AssetName;
            if (string.IsNullOrEmpty(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                name = "ClamGuard-update.zip";
            Directory.CreateDirectory(AppPaths.UpdatesDir);
            string target = Path.Combine(AppPaths.UpdatesDir, name);
            string part = target + ".part";
            try
            {
                if (File.Exists(part)) File.Delete(part);
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(info.DownloadUrl);
                request.UserAgent = "ClamGuard/" + AppPaths.ProductVersion;
                request.AllowAutoRedirect = true;
                request.Timeout = 30000;
                request.ReadWriteTimeout = 60000;
                using (WebResponse response = request.GetResponse())
                using (Stream input = response.GetResponseStream())
                using (FileStream output = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    byte[] buffer = new byte[65536];
                    long total = 0;
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        token.ThrowIfCancellationRequested();
                        total += read;
                        if (total > MaxDownloadBytes) throw new InvalidDataException("El paquete supera el tamaño máximo.");
                        output.Write(buffer, 0, read);
                    }
                }

                string actual = ClamInstaller.ComputeSha256(part);
                if (!string.Equals(actual, info.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(part); } catch { }
                    error = "La verificación SHA-256 falló: el archivo descargado no coincide con el publicado. Se descartó.";
                    AppLog.Error(error);
                    return null;
                }
                if (File.Exists(target)) File.Delete(target);
                File.Move(part, target);
                AppLog.Ok("Actualización descargada y verificada (SHA-256 " + actual + "): " + target);
                return target;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(part)) File.Delete(part); } catch { }
                error = "No se pudo descargar la actualización: " + ex.Message;
                return null;
            }
        }

        private static bool IsNewer(string remote, string current)
        {
            try
            {
                Version vRemote = new Version(Normalize(remote));
                Version vCurrent = new Version(Normalize(current));
                return vRemote > vCurrent;
            }
            catch
            {
                return false;
            }
        }

        private static string Normalize(string v)
        {
            if (string.IsNullOrEmpty(v)) return "0.0.0.0";
            v = v.Trim().TrimStart('v', 'V');
            int dash = v.IndexOfAny(new char[] { '-', '+', ' ' });
            if (dash > 0) v = v.Substring(0, dash);
            string[] parts = v.Split('.');
            if (parts.Length == 1) v += ".0.0.0";
            else if (parts.Length == 2) v += ".0.0";
            else if (parts.Length == 3) v += ".0";
            return v;
        }
    }

    /// <summary>
    /// Abre enlaces y carpetas sin heredar los privilegios de administrador:
    /// se delega en el Explorador, que se ejecuta con los permisos normales
    /// del usuario. Así el navegador no se abre como administrador.
    /// </summary>
    public static class SafeShell
    {
        public static bool OpenUrl(string url)
        {
            Uri uri;
            if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out uri)) return false;
            if (uri.Scheme != Uri.UriSchemeHttps) return false;
            if (url.IndexOf('"') >= 0) return false;
            try
            {
                Process.Start(ExplorerPath(), "\"" + uri.AbsoluteUri + "\"");
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static void SelectFile(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || path.IndexOf('"') >= 0) return;
                Process.Start(ExplorerPath(), "/select,\"" + path + "\"");
            }
            catch
            {
            }
        }

        private static string ExplorerPath()
        {
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string path = Path.Combine(windir, "explorer.exe");
            return File.Exists(path) ? path : "explorer.exe";
        }
    }
}
