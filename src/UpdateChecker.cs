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
        /// <summary>Huellas SHA-256 y su firma (SHA256SUMS.txt y .sig) de la versión.</summary>
        public string SumsUrl = string.Empty;
        public string SignatureUrl = string.Empty;

        /// <summary>Solo las versiones firmadas se pueden instalar sin preguntar.</summary>
        public bool IsSigned { get { return !string.IsNullOrEmpty(SumsUrl) && !string.IsNullOrEmpty(SignatureUrl); } }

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
        /// <summary>
        /// Repositorio del que se actualiza ClamGuard. Es el único sitio que hay
        /// que cambiar al llevar estos cambios a otro repositorio (junto con la
        /// clave pública de ReleaseSignature).
        /// </summary>
        public const string Repo = "Christiam180696-Paris/ClamGuard";
        private const string ApiUrl = "https://api.github.com/repos/" + Repo + "/releases/latest";
        private const string AllowedPrefix = "https://github.com/" + Repo + "/";
        private const long MaxDownloadBytes = 100L * 1024 * 1024;
        private const int MaxSmallDownloadBytes = 64 * 1024;
        private const long MaxExeBytes = 50L * 1024 * 1024;

        /// <summary>Nueva versión, o null si no la hay o no se pudo consultar.</summary>
        public static UpdateInfo Check()
        {
            string error;
            return CheckDetailed(out error);
        }

        /// <summary>
        /// Como Check, pero distingue «no hay versión nueva» (null, error vacío) de
        /// «no se pudo consultar» (null, con error).
        /// </summary>
        public static UpdateInfo CheckDetailed(out string error)
        {
            error = string.Empty;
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
                return ParseRelease(json);
            }
            catch (WebException ex)
            {
                // Sin ninguna versión publicada GitHub responde 404: no es un error.
                HttpWebResponse response = ex.Response as HttpWebResponse;
                if (response != null && response.StatusCode == HttpStatusCode.NotFound) return null;
                error = ex.Message;
                return null;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return null;
            }
        }

        /// <summary>Interpreta la respuesta de la API de GitHub (público para las pruebas).</summary>
        public static UpdateInfo ParseRelease(string json)
        {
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
            GitHubAsset sums = PickAsset(release.Assets, "/SHA256SUMS.txt");
            GitHubAsset sig = PickAsset(release.Assets, "/SHA256SUMS.txt.sig");
            if (sums != null) info.SumsUrl = sums.DownloadUrl;
            if (sig != null) info.SignatureUrl = sig.DownloadUrl;

            if (string.IsNullOrEmpty(info.Version)) return null;
            if (!IsNewer(info.Version, AppPaths.ProductVersion)) return null;
            return info;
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
            // Se compara la ruta ya normalizada: "/repo/../otro" no pasa.
            return uri.AbsoluteUri.StartsWith(AllowedPrefix, StringComparison.OrdinalIgnoreCase);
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
            return DownloadVerified(info, info.Sha256, token, out error);
        }

        /// <summary>Igual, pero con la huella esperada indicada (la de SHA256SUMS.txt firmado).</summary>
        private static string DownloadVerified(UpdateInfo info, string expectedSha256, CancellationToken token, out string error)
        {
            error = string.Empty;
            if (info == null || string.IsNullOrEmpty(expectedSha256) || expectedSha256.Length != 64)
            {
                error = "No hay una huella SHA-256 con la que verificar el paquete.";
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
                if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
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

        /// <summary>
        /// Prepara una versión firmada para instalarla sin preguntar: descarga
        /// SHA256SUMS.txt y su firma, comprueba la firma con la clave pública de
        /// ClamGuard, descarga el paquete, comprueba su hash contra las huellas
        /// firmadas, extrae solo ClamGuard.exe y comprueba también su hash y su
        /// versión. Devuelve la ruta del ejecutable preparado o null.
        /// </summary>
        public static string StageSignedUpdate(UpdateInfo info, CancellationToken token, out string exeSha256, out string error)
        {
            error = string.Empty;
            exeSha256 = null;
            if (info == null || !info.IsSigned)
            {
                error = "La versión no está firmada; no se instala automáticamente.";
                return null;
            }
            if (!IsAllowedUrl(info.SumsUrl) || !IsAllowedUrl(info.SignatureUrl))
            {
                error = "Los enlaces de las huellas no pertenecen al repositorio.";
                return null;
            }
            byte[] sumsBytes = DownloadSmall(info.SumsUrl, out error);
            if (sumsBytes == null) return null;
            byte[] sigBytes = DownloadSmall(info.SignatureUrl, out error);
            if (sigBytes == null) return null;
            if (!ReleaseSignature.Verify(sumsBytes, Encoding.ASCII.GetString(sigBytes)))
            {
                error = "La firma de la versión " + info.Version + " no es válida. No se instala.";
                AppLog.Error(error);
                return null;
            }
            Dictionary<string, string> sums = ReleaseSignature.ParseSums(Encoding.ASCII.GetString(sumsBytes));
            string expected;
            string exeExpected;
            if (string.IsNullOrEmpty(info.AssetName) || !sums.TryGetValue(info.AssetName, out expected) ||
                !sums.TryGetValue("ClamGuard.exe", out exeExpected))
            {
                error = "Las huellas firmadas no incluyen el paquete de esta versión. No se instala.";
                AppLog.Error(error);
                return null;
            }

            // El paquete se comprueba directamente contra la huella firmada.
            string package = DownloadVerified(info, expected, token, out error);
            if (package == null) return null;

            string staged = Path.Combine(AppPaths.UpdatesDir, "staging", "ClamGuard.exe");
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(staged));
                if (File.Exists(staged)) File.Delete(staged);
                if (package.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    if (!ExtractExe(package, staged, out error)) return null;
                }
                else
                {
                    File.Copy(package, staged, true);
                }
            }
            catch (Exception ex)
            {
                error = "No se pudo preparar la actualización: " + ex.Message;
                return null;
            }

            try { File.Delete(package); } catch { }
            if (!string.Equals(ClamInstaller.ComputeSha256(staged), exeExpected, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(staged); } catch { }
                error = "ClamGuard.exe no coincide con las huellas firmadas. No se instala.";
                AppLog.Error(error);
                return null;
            }
            if (!ValidateStagedExe(staged, info.Version, out error))
            {
                try { File.Delete(staged); } catch { }
                return null;
            }
            AppLog.Ok("Versión " + info.Version + " verificada (firma y SHA-256) y preparada.");
            exeSha256 = exeExpected.ToLowerInvariant();
            return staged;
        }

        /// <summary>
        /// Extrae solo la entrada que se llama exactamente ClamGuard.exe (nada de
        /// rutas: evita escribir fuera de la carpeta), con un tamaño máximo.
        /// </summary>
        public static bool ExtractExe(string zipPath, string destination, out string error)
        {
            error = string.Empty;
            try
            {
                using (FileStream fs = File.OpenRead(zipPath))
                using (System.IO.Compression.ZipArchive zip = new System.IO.Compression.ZipArchive(fs,
                    System.IO.Compression.ZipArchiveMode.Read))
                {
                    foreach (System.IO.Compression.ZipArchiveEntry entry in zip.Entries)
                    {
                        if (!string.Equals(entry.FullName, "ClamGuard.exe", StringComparison.OrdinalIgnoreCase)) continue;
                        if (entry.Length <= 0 || entry.Length > MaxExeBytes)
                        {
                            error = "ClamGuard.exe tiene un tamaño no válido en el paquete.";
                            return false;
                        }
                        using (Stream input = entry.Open())
                        using (FileStream output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            byte[] buffer = new byte[65536];
                            long total = 0;
                            int read;
                            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                total += read;
                                if (total > MaxExeBytes) throw new InvalidDataException("ClamGuard.exe supera el tamaño máximo.");
                                output.Write(buffer, 0, read);
                            }
                        }
                        return true;
                    }
                }
                error = "El paquete no contiene ClamGuard.exe.";
                return false;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(destination)) File.Delete(destination); } catch { }
                error = "No se pudo extraer ClamGuard.exe: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// El ejecutable preparado debe ser ClamGuard, de la versión anunciada y
        /// más nueva que la actual (nunca se instala una versión anterior).
        /// </summary>
        public static bool ValidateStagedExe(string exe, string expectedVersion, out string error)
        {
            error = string.Empty;
            try
            {
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(exe);
                if (!string.Equals(fvi.ProductName, AppPaths.ProductName, StringComparison.OrdinalIgnoreCase))
                {
                    error = "El ejecutable descargado no es ClamGuard.";
                    return false;
                }
                string fileVersion = fvi.FileVersion ?? string.Empty;
                if (!SameVersion(fileVersion, expectedVersion))
                {
                    error = "La versión del ejecutable (" + fileVersion + ") no coincide con la publicada (" + expectedVersion + ").";
                    return false;
                }
                if (!IsNewer(fileVersion, AppPaths.ProductVersion))
                {
                    error = "La versión descargada no es más nueva que la instalada.";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = "No se pudo comprobar el ejecutable descargado: " + ex.Message;
                return false;
            }
        }

        private static bool SameVersion(string a, string b)
        {
            try { return new Version(Normalize(a)) == new Version(Normalize(b)); }
            catch { return false; }
        }

        private static byte[] DownloadSmall(string url, out string error)
        {
            error = string.Empty;
            try
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
                request.UserAgent = "ClamGuard/" + AppPaths.ProductVersion;
                request.AllowAutoRedirect = true;
                request.Timeout = 30000;
                request.ReadWriteTimeout = 30000;
                using (WebResponse response = request.GetResponse())
                using (Stream input = response.GetResponseStream())
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] buffer = new byte[8192];
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (ms.Length + read > MaxSmallDownloadBytes) throw new InvalidDataException("Archivo demasiado grande.");
                        ms.Write(buffer, 0, read);
                    }
                    return ms.ToArray();
                }
            }
            catch (Exception ex)
            {
                error = "No se pudo descargar " + url + ": " + ex.Message;
                return null;
            }
        }

        public static bool IsNewer(string remote, string current)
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
