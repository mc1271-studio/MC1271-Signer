using System.Diagnostics;
using System.Drawing;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

static class Program
{
    [STAThread] static void Main(string[] args){
        if(args.Length>=2&&args[0]=="--self-test"){try{SelfTest(args[1],args.Skip(2).ToArray());Environment.ExitCode=0;}catch(Exception e){File.WriteAllText(args[1],e.ToString());Environment.ExitCode=1;}return;}
        ApplicationConfiguration.Initialize();if(args.Length==2&&args[0]=="--demo"){using var w=new MainWindow();w.Demo(args[1]);return;}Application.Run(new MainWindow());
    }
    static void SelfTest(string report,string[] apkArgs){
        string root=Directory.CreateTempSubdirectory("mc1271-signer-test-").FullName;
        var checks=new List<string>();
        try{
            using var rsa=RSA.Create(2048);var req=new CertificateRequest("CN=MC1271 Signer Isolated Test",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.3")},false));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature,true));
            using var cert=req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1),DateTimeOffset.Now.AddDays(2));string pass=Guid.NewGuid().ToString();string pfx=Path.Combine(root,"test.pfx");File.WriteAllBytes(pfx,cert.Export(X509ContentType.Pfx,pass));
            using(var c=Engine.Load(pfx,pass))checks.Add("PFX import and key validation");string pem=Path.Combine(root,"test.pem"),key=Path.Combine(root,"test.key");File.WriteAllText(pem,cert.ExportCertificatePem());File.WriteAllText(key,rsa.ExportPkcs8PrivateKeyPem());using(var c=Engine.Load(pem,"",key))checks.Add("PEM certificate + private key imported");
            try{using var x=Engine.Load(pfx,"wrong");throw new Exception("Wrong password accepted.");}catch(CryptographicException){checks.Add("Wrong password rejected");}
            var input=Path.Combine(root,"input");Directory.CreateDirectory(input);File.WriteAllText(Path.Combine(input,"hello.txt"),"MC1271 test");
            string exe=Path.Combine(input,"sample.exe");File.Copy(Environment.ProcessPath!,exe);
            string oldHash=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exe))); string zip=Path.Combine(root,"batch.zip");ZipFile.CreateFromDirectory(input,zip);
            var output=Engine.Sign(pfx,pass,[exe,zip],Path.Combine(root,"out"),"",checks.Add);
            checks.Add(JsonSerializer.Serialize(output));
            if(output.Files!=3||output.Failed!=0||output.Native+output.Untrusted!=2)throw new Exception("Native signing did not verify as Valid/NotTrusted. " + string.Join(" | ",checks));
            string signed=Directory.GetFiles(output.Destination,"*.signed.zip",SearchOption.AllDirectories).Single();
            checks.Add(Engine.VerifyZip(signed));
            var standalone=Directory.GetDirectories(output.Destination).Single(x=>Directory.GetFiles(x,"*.exe").Length==1);
            checks.Add(Engine.VerifyFolder(standalone));
            var target=Directory.GetFiles(standalone,"*.exe").Single();using(var fs=File.Open(target,FileMode.Append)){fs.WriteByte(123);}
            try{Engine.VerifyFolder(standalone);throw new Exception("Modified file accepted.");}catch(CryptographicException){checks.Add("Modified file rejected");}
            var bad=Path.Combine(root,"bad.zip");using(var z=ZipFile.Open(bad,ZipArchiveMode.Create)){using var w=new StreamWriter(z.CreateEntry("../escape.txt").Open());w.Write("bad");}
            try{Engine.Sign(pfx,pass,[bad],Path.Combine(root,"out"),"",_=>{});throw new Exception("Traversal accepted.");}catch(InvalidDataException){checks.Add("Traversal rejected");}
            if(File.Exists(Path.Combine(root,"escape.txt")))throw new Exception("Traversal escaped");
            if(oldHash!=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exe))))throw new Exception("Original modified");checks.Add("Original input SHA256 unchanged: "+oldHash);
            if(apkArgs.Length==3){var a=Engine.Sign(pfx,pass,[apkArgs[2]],Path.Combine(root,"apk-out"),"",checks.Add,"",apkArgs[0],apkArgs[1]);checks.Add(JsonSerializer.Serialize(a));if(a.Apk!=1||a.Failed!=0)throw new Exception("APK test failed: "+string.Join(" | ",checks));}File.WriteAllLines(report,checks);
        }finally{Directory.Delete(root,true);}
    }
}
sealed class MainWindow:Form
{
    readonly TextBox cert=new(){ReadOnly=true},pass=new(){UseSystemPasswordChar=true},timestamp=new(),output=new(){ReadOnly=true};
    readonly ListBox queue=new(){SelectionMode=SelectionMode.MultiExtended};
    readonly TextBox log=new(){Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,WordWrap=false};
    readonly Label certStatus=new(){Text="尚未导入证书 / No certificate",AutoSize=true},status=new(){AutoSize=true,Text="READY   •   SHA-256"};
    readonly ProgressBar progress=new(){Style=ProgressBarStyle.Marquee,MarqueeAnimationSpeed=0,Dock=DockStyle.Bottom,Height=4};
    readonly List<Control> busy=new();
    string last="",keyFile="",java="",apkSigner=""; bool english=false;
    static readonly Color Bg=Color.FromArgb(16,23,36),Panel=Color.FromArgb(26,36,52),Ink=Color.FromArgb(230,240,252),Accent=Color.FromArgb(45,211,180);
    public MainWindow(){
        Text="MC1271 Signer 1.0 | 数字签名工作台";MinimumSize=new Size(950,740);Size=new Size(1060,790);StartPosition=FormStartPosition.CenterScreen;BackColor=Bg;ForeColor=Ink;Font=new Font("Microsoft YaHei UI",9);AutoScaleMode=AutoScaleMode.Dpi;
        var root=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(22),ColumnCount=1,RowCount=7};root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute,88));root.RowStyles.Add(new RowStyle(SizeType.Absolute,145));root.RowStyles.Add(new RowStyle(SizeType.Percent,48));root.RowStyles.Add(new RowStyle(SizeType.Absolute,58));root.RowStyles.Add(new RowStyle(SizeType.Absolute,79));root.RowStyles.Add(new RowStyle(SizeType.Percent,52));root.RowStyles.Add(new RowStyle(SizeType.Absolute,33));Controls.Add(root);Controls.Add(progress);
        var header=new Panel{Dock=DockStyle.Fill};header.Controls.Add(new Label{Text="MC1271  /  SIGNER",Font=new Font("Segoe UI",23,FontStyle.Bold),ForeColor=Accent,AutoSize=true,Location=new Point(0,1)});header.Controls.Add(new Label{Text="MC1271 STUDIO   •   Authenticode + CMS   •   SHA-256",ForeColor=Ink,AutoSize=true,Location=new Point(3,57)});root.Controls.Add(header,0,0);
        var certificate=Grid(3);certificate.Controls.Add(Label("证书文件 / Certificate"),0,0);certificate.Controls.Add(cert,1,0);certificate.Controls.Add(Button("导入 / Import",()=>{using var d=new OpenFileDialog{Filter="Certificates (*.pfx;*.p12;*.pem;*.crt)|*.pfx;*.p12;*.pem;*.crt"};if(d.ShowDialog()==DialogResult.OK){keyFile="";if(!new[]{".pfx",".p12"}.Contains(Path.GetExtension(d.FileName),StringComparer.OrdinalIgnoreCase)){using var k=new OpenFileDialog{Title="选择匹配的 PEM 私钥 / Select matching PEM private key",Filter="PEM keys (*.pem;*.key)|*.pem;*.key|All files|*.*"};if(k.ShowDialog()!=DialogResult.OK)return;keyFile=k.FileName;}cert.Text=d.FileName;certStatus.Text="输入密码后验证 / Enter password";pass.Clear();}}),2,0);
        certificate.Controls.Add(Label("证书密码 / Password"),0,1);certificate.Controls.Add(pass,1,1);certificate.Controls.Add(Button("验证 / Check",CheckCertificate),2,1);
        certificate.Controls.Add(Label("证书状态 / Identity"),0,2);certificate.Controls.Add(certStatus,1,2);certificate.SetColumnSpan(certStatus,2);root.Controls.Add(certificate,0,1);
        var qpanel=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2,BackColor=Panel,Padding=new Padding(10)};qpanel.RowStyles.Add(new RowStyle(SizeType.Absolute,44));qpanel.RowStyles.Add(new RowStyle(SizeType.Percent,100));var bar=Bar();bar.Controls.Add(Button("添加文件 / Add files",AddFiles));bar.Controls.Add(Button("移除 / Remove",()=>{foreach(var x in queue.SelectedItems.Cast<string>().ToArray())queue.Items.Remove(x);}));bar.Controls.Add(Button("清空 / Clear",()=>queue.Items.Clear()));qpanel.Controls.Add(bar,0,0);queue.Dock=DockStyle.Fill;queue.BackColor=Bg;queue.ForeColor=Ink;queue.BorderStyle=BorderStyle.FixedSingle;queue.AllowDrop=true;queue.DragEnter+=(_,e)=>{if(e.Data?.GetDataPresent(DataFormats.FileDrop)==true)e.Effect=DragDropEffects.Copy;};queue.DragDrop+=(_,e)=>{if(e.Data?.GetData(DataFormats.FileDrop) is string[] fs)Add(fs);};qpanel.Controls.Add(queue,0,1);root.Controls.Add(qpanel,0,2);busy.Add(queue);
        var opt=Grid(1);opt.Controls.Add(Label("输出目录 / Output"),0,0);output.Text=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads");opt.Controls.Add(output,1,0);opt.Controls.Add(Button("选择 / Browse",()=>{using var d=new FolderBrowserDialog();if(d.ShowDialog()==DialogResult.OK)output.Text=d.SelectedPath;}),2,0);root.Controls.Add(opt,0,3);
        var options=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=2};options.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,190));options.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));options.RowStyles.Add(new RowStyle(SizeType.Absolute,30));options.RowStyles.Add(new RowStyle(SizeType.Percent,100));options.Controls.Add(Label("可选时间戳 / Timestamp"),0,0);options.Controls.Add(timestamp,1,0);var action=Bar();action.Controls.Add(Button("开始签名 / SIGN",async()=>await Sign(),true));action.Controls.Add(Button("验签包 / Verify",async()=>await Verify()));action.Controls.Add(Button("打开输出 / Open",()=>{if(Directory.Exists(last))Process.Start(new ProcessStartInfo(last){UseShellExecute=true});}));action.Controls.Add(Button("APK 工具 / SDK",ConfigureApk));action.Controls.Add(Button("中 / EN",ToggleLanguage));options.Controls.Add(action,0,1);options.SetColumnSpan(action,2);root.Controls.Add(options,0,4);
        log.Dock=DockStyle.Fill;log.BackColor=Panel;log.ForeColor=Ink;log.Font=new Font("Consolas",10);log.BorderStyle=BorderStyle.FixedSingle;log.Text="导入个人 PFX/P12，选择文件或 ZIP。原文件不会被覆盖。\r\n普通文件使用 CMS 签名清单；Windows 支持的格式另尝试 Authenticode。\r\n证书信任与完整性验证不同，不会安装根证书。\r\n";root.Controls.Add(log,0,5);root.Controls.Add(status,0,6);
        foreach(var t in new[]{cert,pass,timestamp,output}){t.Dock=DockStyle.Fill;t.BackColor=Panel;t.ForeColor=Ink;t.BorderStyle=BorderStyle.FixedSingle;}busy.AddRange([pass,timestamp]);english=true;ToggleLanguage();
    }
    public void Demo(string folder){
        Directory.CreateDirectory(folder);string root=Directory.CreateTempSubdirectory("mc1271-signer-demo-").FullName;
        try{
            Show();Application.DoEvents();PerformLayout();void Frame(string name){PerformLayout();Refresh();Application.DoEvents();using var img=new Bitmap(Width,Height);DrawToBitmap(img,new Rectangle(0,0,Width,Height));img.Save(Path.Combine(folder,name+".png"),System.Drawing.Imaging.ImageFormat.Png);}
            Frame("01");
            using var rsa=RSA.Create(2048);var req=new CertificateRequest("CN=Demo Code Signing",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.3")},false));using var c=req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1),DateTimeOffset.Now.AddYears(1));
            var pw=Guid.NewGuid().ToString();var pfx=Path.Combine(root,"demo.pfx");File.WriteAllBytes(pfx,c.Export(X509ContentType.Pfx,pw));cert.Text="Demo-Code-Signing.pfx";pass.Text="••••••••";certStatus.Text="CN=Demo Code Signing | Test certificate";Write("Certificate loaded: CN=Demo Code Signing");Frame("02");
            var source=Path.Combine(root,"input");Directory.CreateDirectory(source);var file=Path.Combine(source,"Demo.exe");File.Copy(Environment.ProcessPath!,file);File.WriteAllText(Path.Combine(source,"Readme.txt"),"Demo");var zip=Path.Combine(root,"Demo.zip");ZipFile.CreateFromDirectory(source,zip);
            queue.Items.Add("Demo.exe");queue.Items.Add("Demo.zip");output.Text="Downloads";Frame("03");
            var result=Engine.Sign(pfx,pw,[file,zip],Path.Combine(root,"output"),"",_=>{});pass.Clear();Write($"Completed: {result.Files} files | Authenticode: {result.Native+result.Untrusted} | failed: {result.Failed}");Write("Demo self-signed certificate: not trusted");Write("CMS manifest: SHA-256 / verified");Frame("04");
            var signed=Directory.GetFiles(result.Destination,"*.signed.zip",SearchOption.AllDirectories).Single();Write(Engine.VerifyZip(signed));Frame("05");
        }finally{Directory.Delete(root,true);}
    }
    static Label Label(string t)=>new(){Text=t,AutoSize=true,Anchor=AnchorStyles.Left};
    static TableLayoutPanel Grid(int rows){var p=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=3,RowCount=rows,Padding=new Padding(10),BackColor=Panel};p.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,205));p.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));p.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,160));for(int i=0;i<rows;i++)p.RowStyles.Add(new RowStyle(SizeType.Percent,100f/rows));return p;}
    static FlowLayoutPanel Bar()=>new(){Dock=DockStyle.Fill,FlowDirection=FlowDirection.LeftToRight,WrapContents=false};
    Button Button(string name,Action click,bool primary=false){var b=new Button{Text=name,AutoSize=true,Height=34,FlatStyle=FlatStyle.Flat,BackColor=primary?Accent:Panel,ForeColor=primary?Bg:Ink,Padding=new Padding(4,0,4,0),Margin=new Padding(3,1,3,1),Font=new Font("Microsoft YaHei UI",9)};b.FlatAppearance.BorderColor=Accent;b.Click+=(_,_)=>click();busy.Add(b);return b;}
    void AddFiles(){using var d=new OpenFileDialog{Multiselect=true,Filter="All files (*.*)|*.*"};if(d.ShowDialog()==DialogResult.OK)Add(d.FileNames);}
    void Add(string[] xs){foreach(var f in xs)if(File.Exists(f)&&!queue.Items.Contains(f))queue.Items.Add(f);}
    void ConfigureApk(){using var a=new OpenFileDialog{Title="Select Android SDK apksigner.jar",Filter="apksigner.jar|apksigner.jar"};if(a.ShowDialog()!=DialogResult.OK)return;using var j=new OpenFileDialog{Title="Select Java JDK java.exe",Filter="java.exe|java.exe"};if(j.ShowDialog()!=DialogResult.OK)return;apkSigner=a.FileName;java=j.FileName;Write("Android signing configured / 已配置 APK 签名");}
    Dictionary<Control,string> labelText=new();void ToggleLanguage(){english=!english; foreach(var c in Walk(this)){if((c is System.Windows.Forms.Label or System.Windows.Forms.Button)&&c!=certStatus&&c!=status&&c.Text!="中 / EN"&&!c.Text.StartsWith("MC1271")){if(!labelText.TryGetValue(c,out var original)){original=c.Text;labelText[c]=original;}var split=original.Split(" / ",2);if(split.Length==2)c.Text=english?split[1]:split[0];}}}static IEnumerable<Control> Walk(Control parent){foreach(Control c in parent.Controls){yield return c;foreach(var child in Walk(c))yield return child;}}
    void CheckCertificate(){try{using var c=Engine.Load(cert.Text,pass.Text,keyFile);certStatus.Text=$"{c.Subject} | {c.NotAfter:yyyy-MM-dd}";Write("Certificate: "+c.Subject+" / "+c.Thumbprint);}catch(Exception e){certStatus.Text="导入失败 / Import failed";Write(e.GetType().Name+": "+e.Message);}}
    void Write(string s){if(InvokeRequired){BeginInvoke(()=>Write(s));return;}log.AppendText(s+"\r\n");log.SelectionStart=log.TextLength;log.ScrollToCaret();}
    void SetBusy(bool b){foreach(var c in busy)c.Enabled=!b;progress.MarqueeAnimationSpeed=b?24:0;status.Text=b?"WORKING   •   请稍候":"READY   •   SHA-256";}
    async Task Sign(){
        var fs=queue.Items.Cast<string>().ToArray();string p=cert.Text,pw=pass.Text,dir=output.Text,ts=timestamp.Text.Trim();if(fs.Length==0||p.Length==0){Write("请选择证书与文件 / Select certificate and files.");return;}
        SetBusy(true);try{var result=await Task.Run(()=>Engine.Sign(p,pw,fs,dir,ts,Write,keyFile,java,apkSigner));last=result.Destination;Write($"完成 / Complete: {result.Files} files; Authenticode valid {result.Native}; not trusted {result.Untrusted}; APK {result.Apk}; failures {result.Failed}");Write(last);status.Text=result.Failed==0?"COMPLETE":"PARTIAL";}catch(Exception e){Write(e.GetType().Name+": "+e.Message);}finally{pass.Clear();pw="";SetBusy(false);}
    }
    async Task Verify(){using var d=new OpenFileDialog{Filter="签名包或清单 / ZIP or manifest|*.zip;manifest.json"};if(d.ShowDialog()!=DialogResult.OK)return;SetBusy(true);try{var f=d.FileName;Write(await Task.Run(()=>Path.GetExtension(f).Equals(".zip",StringComparison.OrdinalIgnoreCase)?Engine.VerifyZip(f):Engine.VerifyFolder(Path.GetDirectoryName(Path.GetDirectoryName(f)!)!)));}catch(Exception e){Write("VERIFY FAILED: "+e.Message);}finally{SetBusy(false);}}
}






