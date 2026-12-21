// 极简截图工具：aiproxy 窗口实拍（PrintWindow）
// 用法：shot.exe <hwnd> <out.png>
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

class Shot
{
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    struct RECT { public int L, T, R, B; }

    static int Main(string[] args)
    {
        if (args.Length < 2) { Console.WriteLine("usage: shot <hwnd> <out.png>"); return 2; }
        IntPtr h = new IntPtr(long.Parse(args[0]));
        RECT r;
        if (!GetWindowRect(h, out r)) { Console.WriteLine("GetWindowRect failed"); return 1; }
        int w = r.R - r.L, ht = r.B - r.T;
        if (w <= 0 || ht <= 0) { Console.WriteLine("bad rect " + w + "x" + ht); return 1; }
        using (Bitmap bmp = new Bitmap(w, ht))
        {
            using (Graphics g = Graphics.FromImage(bmp))
            {
                IntPtr hdc = g.GetHdc();
                bool ok = PrintWindow(h, hdc, 2);
                g.ReleaseHdc(hdc);
                if (!ok) Console.WriteLine("PrintWindow returned false (captured anyway)");
            }
            bmp.Save(args[1], ImageFormat.Png);
        }
        Console.WriteLine("saved " + w + "x" + ht + " -> " + args[1]);
        return 0;
    }
}
