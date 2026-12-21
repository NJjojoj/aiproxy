// aiproxy 控制台（2026-12-18 起就是主程序本体）
// 形态：aiproxy.exe 双击即开窗；窗口由本进程用 WebView2 承载，后端 python 以 aiproxy-core.exe 在后台跑。
// 兼容：带 URL 参数调用（python 侧命令行开窗时）只当窗口宿主，不重复起后端。
// 诊断：全过程写 run\uihost.log，未捕获异常写完整堆栈（排查窗口自己消失用）。
// 编译：csc /target:winexe /platform:x64 /win32icon:<ROOT>\aiproxy.ico
//          /r:<webview>\Microsoft.Web.WebView2.Core.dll /r:<webview>\Microsoft.Web.WebView2.WinForms.dll
//          /out:<webview>\aiproxy.exe UiHost.cs
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

class UiHost
{
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] static extern int GetWindowTextLength(IntPtr h);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lp);
    delegate bool EnumWindowsProc(IntPtr h, IntPtr lp);

    // 「最小化到托盘」是 SW_HIDE，此时 .NET 的 MainWindowHandle 会给 IntPtr.Zero，
    // 只按 MainWindowHandle 判会误认为没有窗口，于是又开一个新窗口。这里按 pid 枚举顶层窗口兜底。
    static IntPtr FindWindowOfProcess(int pid)
    {
        IntPtr found = IntPtr.Zero;
        try
        {
            EnumWindows(delegate(IntPtr h, IntPtr lp)
            {
                uint wp;
                GetWindowThreadProcessId(h, out wp);
                if (wp != (uint)pid) return true;
                if (!IsWindow(h)) return true;
                if (GetWindowTextLength(h) <= 0) return true;
                found = h;
                return false;
            }, IntPtr.Zero);
        }
        catch { }
        return found;
    }

    const int DEFAULT_PORT = 7899;

    static string _logPath;
    static readonly object _logLock = new object();

    static void Log(string msg)
    {
        try
        {
            if (_logPath == null) return;
            lock (_logLock)
            {
                File.AppendAllText(_logPath,
                    DateTime.Now.ToString("HH:mm:ss.fff") + " [" + Process.GetCurrentProcess().Id + "] " + msg + Environment.NewLine,
                    Encoding.UTF8);
            }
        }
        catch { }
    }

    // runtime\webview\aiproxy.exe -> 上两级就是程序根目录
    static string Root()
    {
        string d = Application.StartupPath;
        try { d = Path.GetFullPath(Path.Combine(d, "..", "..")); } catch { }
        return d;
    }

    static int ReadIntFromJson(string path, string key, int dflt)
    {
        try
        {
            if (!File.Exists(path)) return dflt;
            string s = File.ReadAllText(path);
            Match m = Regex.Match(s, "\"" + key + "\"\\s*:\\s*(\\d+)");
            if (m.Success) return int.Parse(m.Groups[1].Value);
        }
        catch { }
        return dflt;
    }

    static int ReadHostPid(string pidfile)
    {
        try
        {
            if (!File.Exists(pidfile)) return 0;
            Match m = Regex.Match(File.ReadAllText(pidfile), "\"pid\"\\s*:\\s*(\\d+)");
            if (m.Success) return int.Parse(m.Groups[1].Value);
        }
        catch { }
        return 0;
    }

    static bool PortOpen(int port)
    {
        try
        {
            using (TcpClient c = new TcpClient())
            {
                IAsyncResult ar = c.BeginConnect("127.0.0.1", port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(400)) return false;
                c.EndConnect(ar);
                return true;
            }
        }
        catch { return false; }
    }

    // 已经有控制台窗口在：把它的窗口拉到前台，本进程直接退出（单实例）
    static bool ActivateExisting(string pidfile, int self)
    {
        int pid = ReadHostPid(pidfile);
        Log("ActivateExisting: pidfile pid=" + pid + " self=" + self);
        if (pid <= 0 || pid == self) return false;
        try
        {
            Process p = Process.GetProcessById(pid);
            IntPtr h = p.MainWindowHandle;
            if (h == IntPtr.Zero) h = FindWindowOfProcess(pid);   // 隐藏到托盘的窗口兜底
            Log("ActivateExisting: process=" + pid + " hwnd=" + h.ToInt64());
            if (h == IntPtr.Zero) return false;
            bool vis = IsWindowVisible(h);
            ShowWindow(h, vis ? 9 : 5);   // 可见/最小化 -> SW_RESTORE；隐藏到托盘 -> SW_SHOW
            SetForegroundWindow(h);
            return true;
        }
        catch (Exception ex) { Log("ActivateExisting failed: " + ex.Message); return false; }
    }

    static bool StartBackend(string root, int port)
    {
        string core = Path.Combine(root, @"runtime\aiproxy-core.exe");
        if (!File.Exists(core)) core = Path.Combine(root, @"runtime\pythonw.exe");
        Log("StartBackend: core=" + core + " exists=" + File.Exists(core) + " port=" + port);
        if (File.Exists(core))
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(core, "\"" + Path.Combine(root, "aiproxy.py") + "\" gui --no-browser");
                psi.WorkingDirectory = root;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                // 2026-12-20 修复：进程环境里存在大小写重名的变量（NO_PROXY 与 no_proxy、HTTPS_PROXY 与 https_proxy …）时，
                // psi.EnvironmentVariables（StringDictionary，大小写不敏感）拷贝当前环境会撞键，
                // 抛「已添加项。字典中的关键字:“https_proxy”…」，后端根本起不来（窗口只剩 127.0.0.1 错误页）。
                // 做法：先找出所有大小写重名的变量并从当前进程摘掉，拷完环境后按原名写回 psi，最后恢复当前进程环境。
                System.Collections.Generic.Dictionary<string, string> dupEnv = new System.Collections.Generic.Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    System.Collections.IDictionary envNow = Environment.GetEnvironmentVariables();
                    System.Collections.Generic.Dictionary<string, int> nameCount = new System.Collections.Generic.Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (System.Collections.DictionaryEntry de in envNow)
                    {
                        string ek = (string)de.Key;
                        int ec = 0;
                        nameCount.TryGetValue(ek, out ec);
                        nameCount[ek] = ec + 1;
                    }
                    foreach (System.Collections.DictionaryEntry de in envNow)
                    {
                        string ek = (string)de.Key;
                        if (nameCount[ek] > 1 && !dupEnv.ContainsKey(ek)) dupEnv[ek] = (string)de.Value;
                    }
                    foreach (string ek in new System.Collections.Generic.List<string>(dupEnv.Keys))
                    {
                        try { while (Environment.GetEnvironmentVariable(ek) != null) Environment.SetEnvironmentVariable(ek, null); } catch { }
                    }
                }
                catch (Exception exEnv) { Log("StartBackend: sanitize env failed: " + exEnv.Message); }
                try
                {
                    psi.EnvironmentVariables["AIPROXY_HOST_PID"] = Process.GetCurrentProcess().Id.ToString();
                    foreach (System.Collections.Generic.KeyValuePair<string, string> kv in dupEnv)
                    {
                        if (!psi.EnvironmentVariables.ContainsKey(kv.Key)) psi.EnvironmentVariables[kv.Key] = kv.Value;
                    }
                    Process p = Process.Start(psi);
                    Log("StartBackend: started pid=" + (p == null ? 0 : p.Id));
                }
                finally
                {
                    foreach (System.Collections.Generic.KeyValuePair<string, string> kv in dupEnv)
                    {
                        try { Environment.SetEnvironmentVariable(kv.Key, kv.Value); } catch { }
                    }
                }
            }
            catch (Exception ex) { Log("StartBackend failed: " + ex.Message); }
        }
        // 等后端把端口挂上（首次启动要起内核，最多 30 秒；界面起来后自己会轮询）
        for (int i = 0; i < 120; i++)
        {
            if (PortOpen(port)) { Log("StartBackend: port ready after " + (i * 250) + "ms"); return true; }
            Thread.Sleep(250);
        }
        Log("StartBackend: port NOT ready after 30s");
        return false;
    }

    [STAThread]
    static void Main(string[] args)
    {
        string root = Root();
        _logPath = Path.Combine(root, @"run\uihost.log");
        Log("===== start args=[" + string.Join(" ", args) + "] root=" + root + " =====");

        AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
        {
            Log("UNHANDLED: " + (e.ExceptionObject as Exception));
        };
        Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e)
        {
            Log("THREAD EXCEPTION: " + e.Exception);
        };
        AppDomain.CurrentDomain.ProcessExit += delegate(object s, EventArgs e)
        {
            Log("ProcessExit");
        };

        string profile = Path.Combine(root, @"run\ui-profile");
        string url;
        int w = 1291, h = 747, x = 159, y = 297;

        int port = ReadIntFromJson(Path.Combine(root, "config.json"), "web_port", DEFAULT_PORT);
        Log("port=" + port);

        // 窗口几何记忆：上次关窗时的位置/大小/是否最大化（run\ui-window.json）
        string wpath = Path.Combine(root, @"run\ui-window.json");
        if (args.Length == 0)
        {
            w = Math.Max(720, ReadIntFromJson(wpath, "w", w));
            h = Math.Max(520, ReadIntFromJson(wpath, "h", h));
            x = ReadIntFromJson(wpath, "x", x);
            y = ReadIntFromJson(wpath, "y", y);
            Log("remembered geometry " + w + "x" + h + " at " + x + "," + y);
        }
        bool startMax = (args.Length == 0) && ReadIntFromJson(wpath, "max", 0) == 1;

        if (args.Length > 0 && args[0].StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            // 兼容旧调用：python 侧开窗（它自己已经是后端），只负责显示
            url = args[0];
            if (args.Length >= 5)
            {
                int.TryParse(args[1], out w);
                int.TryParse(args[2], out h);
                int.TryParse(args[3], out x);
                int.TryParse(args[4], out y);
            }
        }
        else
        {
            if (ActivateExisting(Path.Combine(root, @"run\edge.pid"), Process.GetCurrentProcess().Id))
            {
                Log("existing window activated, exit");
                return;
            }
            if (!PortOpen(port)) StartBackend(root, port);
            else Log("backend already up, reuse");
            url = "http://127.0.0.1:" + port + "/";
        }

        if (w < 640) w = 640;
        if (h < 480) h = 480;

        try
        {
            Directory.CreateDirectory(profile);
            Environment.SetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER", profile, EnvironmentVariableTarget.Process);
            Log("profile=" + profile);
        }
        catch (Exception ex) { Log("profile setup failed: " + ex.Message); }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        Form f = new Form();
        f.Text = "aiproxy — 私人专用 AI 代理控制台";
        f.StartPosition = FormStartPosition.Manual;
        f.Size = new Size(w, h);
        if (x >= 0 && y >= 0) f.Location = new Point(x, y);
        else f.StartPosition = FormStartPosition.CenterScreen;
        f.MinimumSize = new Size(720, 520);
        f.BackColor = Color.FromArgb(16, 18, 22);   // 深色底，避免加载瞬间白闪
        try { f.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
        catch { }

        WebView2 web = new WebView2();
        web.Dock = DockStyle.Fill;
        web.DefaultBackgroundColor = Color.FromArgb(16, 18, 22);
        f.Controls.Add(web);

        // 页面标题跟随，方便托盘/看门狗按标题找回窗口
        web.CoreWebView2InitializationCompleted += delegate(object s, CoreWebView2InitializationCompletedEventArgs e)
        {
            Log("WebView2 init: success=" + e.IsSuccess + (e.InitializationException != null ? " err=" + e.InitializationException.Message : ""));
            if (!e.IsSuccess) return;
            web.CoreWebView2.DocumentTitleChanged += delegate(object s2, object e2)
            {
                string t = web.CoreWebView2.DocumentTitle;
                if (!string.IsNullOrEmpty(t)) { f.Text = t; Log("title=" + t); }
            };
            web.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
            web.CoreWebView2.Settings.IsStatusBarEnabled = false;
        };

        int navTries = 0;
        web.NavigationCompleted += delegate(object s, CoreWebView2NavigationCompletedEventArgs e)
        {
            Log("NavigationCompleted: ok=" + e.IsSuccess + " status=" + e.WebErrorStatus);
            if (e.IsSuccess) return;
            // 首次启动时后端可能还没把页面挂上：自动重试，避免一直停在错误页
            if (navTries >= 20) return;
            navTries++;
            Log("navigate retry #" + navTries);
            System.Threading.Timer tm = null;
            tm = new System.Threading.Timer(delegate(object o)
            {
                try
                {
                    f.BeginInvoke((MethodInvoker)delegate
                    {
                        try { web.CoreWebView2.Navigate(url); } catch { }
                    });
                }
                catch { }
                try { tm.Dispose(); } catch { }
            }, null, 1500, System.Threading.Timeout.Infinite);
        };

        f.Shown += delegate(object s, EventArgs e)
        {
            Log("Form Shown, navigate " + url);
            try { web.Source = new Uri(url); }
            catch (Exception ex) { Log("navigate failed: " + ex.Message); }
            if (startMax) f.WindowState = FormWindowState.Maximized;
        };
        f.FormClosing += delegate(object s, FormClosingEventArgs e)
        {
            // 记住关窗时的几何（最大化的记还原后的大小），下次双击原位打开
            try
            {
                Rectangle b = f.WindowState == FormWindowState.Normal ? f.Bounds : f.RestoreBounds;
                int mx = f.WindowState == FormWindowState.Maximized ? 1 : 0;
                File.WriteAllText(wpath,
                    "{\"w\":" + b.Width + ",\"h\":" + b.Height + ",\"x\":" + b.X + ",\"y\":" + b.Y + ",\"max\":" + mx + "}",
                    Encoding.UTF8);
            }
            catch (Exception ex) { Log("save geometry failed: " + ex.Message); }
        };
        f.FormClosed += delegate(object s, FormClosedEventArgs e)
        {
            Log("FormClosed reason=" + e.CloseReason);
            Application.Exit();
        };

        try
        {
            Application.Run(f);
            Log("Application.Run returned");
        }
        catch (Exception ex)
        {
            Log("Application.Run threw: " + ex);
        }
    }
}
