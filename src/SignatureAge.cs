using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace ClamGuard
{
    /// <summary>Antigüedad de las firmas de ClamAV instaladas.</summary>
    public enum SignatureFreshness { Ok, Aging, Stale, Missing }

    /// <summary>
    /// Mide la antigüedad de las firmas por la fecha de compilación de la base
    /// «daily» instalada (no por la del último intento de actualizar): así un
    /// equipo cuya actualización lleva días fallando deja de verse en verde.
    /// </summary>
    public static class SignatureAge
    {
        /// <summary>Más de estos días: aviso amarillo.</summary>
        public const int AgingDays = 3;

        /// <summary>Más de estos días: aviso rojo.</summary>
        public const int StaleDays = 7;

        private const int HeaderLength = 512;
        private const string HeaderPrefix = "ClamAV-VDB:";

        /// <summary>
        /// Fecha de compilación (UTC) de daily.cld o daily.cvd, la más reciente si
        /// existen los dos. Si la cabecera no se puede leer se usa la fecha de
        /// modificación del archivo. Sin ningún daily devuelve null.
        /// </summary>
        public static DateTime? ReadBuildUtc(string databaseDir)
        {
            if (string.IsNullOrEmpty(databaseDir)) return null;
            DateTime? best = null;
            string[] names = new string[] { "daily.cld", "daily.cvd" };
            for (int i = 0; i < names.Length; i++)
            {
                DateTime? date = ReadFileBuildUtc(Path.Combine(databaseDir, names[i]));
                if (date.HasValue && (!best.HasValue || date.Value > best.Value)) best = date;
            }
            return best;
        }

        private static DateTime? ReadFileBuildUtc(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
            }
            catch
            {
                return null;
            }
            DateTime? header = ReadHeaderTime(path);
            if (header.HasValue) return header;
            try
            {
                return File.GetLastWriteTimeUtc(path);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Cabecera: «ClamAV-VDB:fecha:versión:firmas:nivel:md5:dsig:autor:stime»,
        /// 512 bytes ASCII; stime son segundos Unix.
        /// </summary>
        private static DateTime? ReadHeaderTime(string path)
        {
            try
            {
                byte[] buffer = new byte[HeaderLength];
                int read = 0;
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    while (read < buffer.Length)
                    {
                        int n = stream.Read(buffer, read, buffer.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                }
                string header = Encoding.ASCII.GetString(buffer, 0, read);
                int nul = header.IndexOf('\0');
                if (nul >= 0) header = header.Substring(0, nul);
                header = header.Trim();
                if (!header.StartsWith(HeaderPrefix, StringComparison.Ordinal)) return null;
                string[] fields = header.Split(':');
                if (fields.Length < 9) return null;
                long seconds;
                if (!long.TryParse(fields[8].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out seconds))
                    return null;
                // Entre 2000 y 2100: un valor fuera de ese rango no es una fecha de verdad.
                if (seconds < 946684800L || seconds > 4102444800L) return null;
                return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Clasifica la antigüedad; days son los días completos transcurridos.</summary>
        public static SignatureFreshness Evaluate(DateTime? buildUtc, DateTime nowUtc, out int days)
        {
            days = 0;
            if (!buildUtc.HasValue) return SignatureFreshness.Missing;
            double total = (nowUtc - buildUtc.Value).TotalDays;
            days = total <= 0 ? 0 : (int)Math.Floor(total);
            if (days > StaleDays) return SignatureFreshness.Stale;
            if (days > AgingDays) return SignatureFreshness.Aging;
            return SignatureFreshness.Ok;
        }

        /// <summary>
        /// Texto del aviso (traducido), o null si no hay que avisar. De las firmas
        /// que faltan se encarga el aviso «Faltan las firmas de virus».
        /// </summary>
        public static string Describe(SignatureFreshness freshness, int days)
        {
            switch (freshness)
            {
                case SignatureFreshness.Aging: return L10n.T("Las firmas tienen {0} días", days);
                case SignatureFreshness.Stale: return L10n.T("Las firmas están desactualizadas ({0} días)", days);
                default: return null;
            }
        }
    }
}
