using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace ClamGuard
{
    public sealed class ThreatRecord
    {
        public DateTime Utc;
        public string Path = string.Empty;
        public string Threat = string.Empty;
        public string Action = string.Empty;
        public string Sha256 = string.Empty;

        public string LocalText
        {
            get { return Utc == DateTime.MinValue ? "-" : Utc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"); }
        }
    }
}
