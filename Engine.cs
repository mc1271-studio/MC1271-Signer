using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

record Entry(string Path, long Bytes, string Sha256, string Authenticode, bool Timestamped);
record Manifest(string Format, string Subject, string Thumbprint, Entry[] Files);
record NativeResult(string Path,string Status,bool Match,bool Timestamped,string Error);
record Outcome(string Destination,int Files,int Native,int Untrusted,int Failed,int Apk);
static class Engine
{
    const string Meta="MC1271-SIGNATURE";
    const long MaxTotal=20L*1024*1024*1024;
    const int MaxEntries=20000;
    static readonly HashSet<string> NativeExtensions=new(StringComparer.OrdinalIgnoreCase){".exe",".dll",".sys",".ocx",".cpl",".scr",".msi",".msp",".ps1",".psm1",".psd1",".cab",".cat",".msix",".appx",".msixbundle",".appxbundle"};
    static readonly JsonSerializerOptions Opt=new(){WriteIndented=true};
    public static X509Certificate2 Load(string pfx,string password,string key=""){
        var c=key.Length==0?X509CertificateLoader.LoadPkcs12FromFile(pfx,password,X509KeyStorageFlags.EphemeralKeySet|X509KeyStorageFlags.Exportable):password.Length==0?X509Certificate2.CreateFromPemFile(pfx,key):X509Certificate2.CreateFromEncryptedPemFile(pfx,password,key);
        if(!c.HasPrivateKey || DateTime.Now<c.NotBefore || DateTime.Now>c.NotAfter){c.Dispose();throw new InvalidOperationException("证书必须包含私钥且处于有效期。 / Valid private-key certificate required.");}
        var eku=c.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if(eku!=null&&!eku.EnhancedKeyUsages.Cast<Oid>().Any(o=>o.Value=="1.3.6.1.5.5.7.3.3"||o.Value=="2.5.29.37.0")){c.Dispose();throw new InvalidOperationException("证书不允许代码签名 / Code signing EKU required.");}
        return c;
    }
    public static string NewOutput(string parent,string name){
        Directory.CreateDirectory(parent);
        for(int i=0;i<10000;i++){string p=Path.Combine(parent,name+(i==0?"":"-"+i));if(!File.Exists(p)&&!Directory.Exists(p)){Directory.CreateDirectory(p);return p;}}throw new IOException("No available output directory.");
    }
    static string Hash(string path){using var s=File.OpenRead(path);return Convert.ToHexString(SHA256.HashData(s));}
    static string Rel(string root,string file)=>Path.GetRelativePath(root,file).Replace('\\','/');
    static bool Reserved(string n)=>n.Replace('\\','/').Split('/').Any(p=>p.Equals(Meta,StringComparison.OrdinalIgnoreCase));
    static void Extract(string archive,string root,bool allowMetadata){
        using var z=ZipFile.OpenRead(archive); if(z.Entries.Count>MaxEntries)throw new InvalidDataException("Too many ZIP entries.");
        long total=0;var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);var rootFull=Path.GetFullPath(root)+Path.DirectorySeparatorChar;
        foreach(var e in z.Entries){
            var n=e.FullName.Replace('\\','/');
            if(n.Length==0||n.StartsWith('/')||n.Contains(':')||n.Split('/').Any(p=>p==".."||p=="."||p.EndsWith(' ')||p.EndsWith('.')||p.IndexOfAny(Path.GetInvalidFileNameChars())>=0)||(!allowMetadata&&Reserved(n)))throw new InvalidDataException("Unsafe or reserved ZIP entry: "+n);
            if(((e.ExternalAttributes>>16)&0xf000)==0xa000)throw new InvalidDataException("ZIP symbolic links are not allowed.");
            string dest=Path.GetFullPath(Path.Combine(root,n));
            if(!dest.StartsWith(rootFull,StringComparison.OrdinalIgnoreCase)||!seen.Add(dest.TrimEnd(Path.DirectorySeparatorChar)))throw new InvalidDataException("Duplicate or unsafe ZIP path.");
            if(n.EndsWith('/')){Directory.CreateDirectory(dest);continue;}
            total=checked(total+e.Length);if(total>MaxTotal)throw new InvalidDataException("ZIP exceeds 20 GiB expanded limit.");
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            using var input=e.Open();using var output=new FileStream(dest,FileMode.CreateNew);
            byte[] buffer=new byte[131072];long written=0;int read;
            while((read=input.Read(buffer))>0){written+=read;if(written>e.Length)throw new InvalidDataException("ZIP entry exceeded declared length.");output.Write(buffer,0,read);}
            if(written!=e.Length)throw new InvalidDataException("ZIP entry length mismatch.");
        }
    }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct TrustFile { public uint Size; [MarshalAs(UnmanagedType.LPWStr)] public string Path; public IntPtr File, Subject; }
    [StructLayout(LayoutKind.Sequential)] struct TrustData { public uint Size; public IntPtr Policy, Sip; public uint Ui, Revocation, Choice; public IntPtr File; public uint StateAction; public IntPtr State, Url; public uint Flags, Context; public IntPtr SignatureSettings; }
    [DllImport("wintrust.dll", ExactSpelling=true, PreserveSig=true)] static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);
    static uint Trust(string file){var f=new TrustFile{Size=(uint)Marshal.SizeOf<TrustFile>(),Path=file};IntPtr mem=Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>());try{Marshal.StructureToPtr(f,mem,false);var t=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),Ui=2,Choice=1,File=mem};var g=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");return WinVerifyTrust(new IntPtr(-1),ref g,ref t);}finally{Marshal.DestroyStructure<TrustFile>(mem);Marshal.FreeHGlobal(mem);}}
    static string Temp()=>Directory.CreateTempSubdirectory("mc1271-signer-").FullName;
    static byte[] Cms(byte[] data,X509Certificate2 cert){
        var cms=new SignedCms(new ContentInfo(data),true);
        using var rsa=cert.GetRSAPrivateKey();using var ec=cert.GetECDsaPrivateKey();
        var signer=new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber,cert){DigestAlgorithm=new Oid("2.16.840.1.101.3.4.2.1"),IncludeOption=X509IncludeOption.EndCertOnly,PrivateKey=(AsymmetricAlgorithm?)rsa??ec??throw new CryptographicException("RSA or ECDSA required.")};
        cms.ComputeSignature(signer,true);var bytes=cms.Encode();var verify=new SignedCms(new ContentInfo(data),true);verify.Decode(bytes);verify.CheckSignature(true);return bytes;
    }
    static NativeResult[] Native(byte[] pfx,string password,string timestamp,string[] files){
        if(files.Length==0)return [];
        using var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("MC1271_Signer.NativeSign.ps1")??Assembly.GetExecutingAssembly().GetManifestResourceStream(Assembly.GetExecutingAssembly().GetManifestResourceNames().Single(x=>x.EndsWith("NativeSign.ps1")))!;
        using var reader=new StreamReader(stream);var code=reader.ReadToEnd();
        var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        psi.ArgumentList.Add("-NoProfile");psi.ArgumentList.Add("-NonInteractive");psi.ArgumentList.Add("-EncodedCommand");psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(code)));
        using var ps=Process.Start(psi)??throw new IOException("PowerShell unavailable.");var stdout=ps.StandardOutput.ReadToEndAsync();var stderr=ps.StandardError.ReadToEndAsync();
        ps.StandardInput.Write(JsonSerializer.Serialize(new {Pfx=Convert.ToBase64String(pfx),Password=password,Timestamp=timestamp,Files=files}));ps.StandardInput.Close();
        if(!ps.WaitForExit(600000)){ps.Kill(true);throw new TimeoutException("Native signing timeout.");}
        var result=stdout.GetAwaiter().GetResult();_ = stderr.GetAwaiter().GetResult();
        if(ps.ExitCode!=0)throw new InvalidOperationException("Windows Authenticode signing process failed.");
        return JsonSerializer.Deserialize<NativeResult[]>(result)??throw new IOException("No verification results.");
    }
    public static Outcome Sign(string pfx,string password,string[] inputs,string parent,string timestamp,Action<string> log,string key="",string java="",string apksigner=""){
        using var c=Load(pfx,password,key);string transferPassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));byte[] pfxBytes=c.Export(X509ContentType.Pfx,transferPassword);
        if(timestamp.Length>0&&(!Uri.TryCreate(timestamp,UriKind.Absolute,out var url)||url.Scheme!="https"))throw new ArgumentException("时间戳地址必须使用 HTTPS。 / HTTPS timestamp URL required.");
        if(inputs.Length==0)throw new ArgumentException("Select files.");
        var dest=NewOutput(parent,"MC1271-Signed-"+DateTime.Now.ToString("yyyyMMdd-HHmmss"));int count=0,native=0,untrusted=0,failed=0,apk=0;
        foreach(var original in inputs){
            bool zip=Path.GetExtension(original).Equals(".zip",StringComparison.OrdinalIgnoreCase);
            string work=Temp();
            try{
                if(zip)Extract(original,work,false);else{if(Reserved(Path.GetFileName(original)))throw new InvalidDataException("Reserved name.");File.Copy(original,Path.Combine(work,Path.GetFileName(original)));}
                var files=Directory.GetFiles(work,"*",SearchOption.AllDirectories).OrderBy(f=>Rel(work,f),StringComparer.Ordinal).ToArray();
                if(files.Length==0)throw new InvalidDataException("Archive contains no files.");
                log($"Processing {Path.GetFileName(original)} | {files.Length} files");
                var supported=files.Where(f=>NativeExtensions.Contains(Path.GetExtension(f))).ToArray();
                var results=Native(pfxBytes,transferPassword,timestamp,supported).ToDictionary(x=>x.Path,StringComparer.OrdinalIgnoreCase);
                var rows=new List<Entry>();
                foreach(var f in files){
                    string status="CMS manifest only";bool time=false; if(Path.GetExtension(f).Equals(".apk",StringComparison.OrdinalIgnoreCase)){if(java.Length>0&&apksigner.Length>0){try{SignApk(f,pfxBytes,transferPassword,java,apksigner,c);status="APK verified (Android)";apk++;}catch(Exception e){status="APK failed: "+e.GetType().Name;failed++;}}else{status="APK native signing not configured; CMS only";failed++;}}else if(Path.GetExtension(f).Equals(".ipa",StringComparison.OrdinalIgnoreCase)){status="IPA native signing requires Apple environment; CMS only";failed++;}
                    if(results.TryGetValue(f,out var s)){
                        uint trust=Trust(f); status=s.Match?(trust==0?"Valid":trust==0x800B0109||trust==0x800B010A?"NotTrusted":s.Status+" (0x"+trust.ToString("X8")+")"):"Failed";time=s.Timestamped;
                        if(s.Match&&status=="Valid")native++;
                        else if(s.Match&&status=="NotTrusted")untrusted++;
                        else failed++;
                        if(timestamp.Length>0&&!time){status+=" / Timestamp missing";failed++;}
                    }
                    rows.Add(new Entry(Rel(work,f),new FileInfo(f).Length,Hash(f),status,time));count++;
                    log($"{status} | {Rel(work,f)}"+(results.TryGetValue(f,out var rr)&&rr.Error.Length>0?" | "+rr.Error:""));
                }
                var metadata=Directory.CreateDirectory(Path.Combine(work,Meta)).FullName;
                byte[] content=JsonSerializer.SerializeToUtf8Bytes(new Manifest("MC1271-SHA256-CMS-v1",c.Subject,c.Thumbprint,rows.ToArray()),Opt);
                File.WriteAllBytes(Path.Combine(metadata,"manifest.json"),content);
                File.WriteAllBytes(Path.Combine(metadata,"manifest.p7s"),Cms(content,c));
                VerifyFolder(work);
                string unit=NewOutput(dest,Path.GetFileNameWithoutExtension(original));
                if(zip){
                    var outZip=Path.Combine(unit,Path.GetFileNameWithoutExtension(original)+".signed.zip");ZipFile.CreateFromDirectory(work,outZip,CompressionLevel.Fastest,false);
                    VerifyZip(outZip);
                }else{foreach(var f in Directory.GetFiles(work))File.Copy(f,Path.Combine(unit,Path.GetFileName(f)));Directory.CreateDirectory(Path.Combine(unit,Meta));foreach(var f in Directory.GetFiles(metadata))File.Copy(f,Path.Combine(unit,Meta,Path.GetFileName(f)));VerifyFolder(unit);}
            }finally{Directory.Delete(work,true);}
        }
        CryptographicOperations.ZeroMemory(pfxBytes);return new(dest,count,native,untrusted,failed,apk);
    }
    static string RunJava(string java,string jar,string[] args,string? password)
    {
        var p=new ProcessStartInfo(java){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        p.ArgumentList.Add("-jar");p.ArgumentList.Add(jar);foreach(var a in args)p.ArgumentList.Add(a);
        using var proc=Process.Start(p)??throw new IOException("Java unavailable.");
        var stdout=proc.StandardOutput.ReadToEndAsync();var stderr=proc.StandardError.ReadToEndAsync();
        if(password!=null){proc.StandardInput.WriteLine(password);proc.StandardInput.WriteLine(password);}proc.StandardInput.Close();
        if(!proc.WaitForExit(300000)){proc.Kill(true);throw new TimeoutException("APK tool timeout.");}
        var result=stdout.GetAwaiter().GetResult();_ = stderr.GetAwaiter().GetResult();
        if(proc.ExitCode!=0)throw new InvalidOperationException("Android signing tool failed.");
        return result;
    }
    static void SignApk(string file,byte[] pfx,string pw,string java,string jar,X509Certificate2 cert)
    {
        if(!File.Exists(java)||!File.Exists(jar))throw new FileNotFoundException("Java / apksigner.jar missing.");
        string temp=Temp();
        try {
            var store=Path.Combine(temp,"temporary.p12");File.WriteAllBytes(store,pfx);
            var dest=Path.Combine(temp,"signed.apk");
            RunJava(java,jar,["sign","--ks",store,"--ks-type","PKCS12","--ks-pass","stdin","--key-pass","stdin","--v1-signing-enabled","true","--v2-signing-enabled","true","--v3-signing-enabled","true","--v4-signing-enabled","false","--out",dest,file],pw);
            string info=RunJava(java,jar,["verify","--verbose","--print-certs",dest],null);
            string fingerprint=Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
            if(!info.Contains(fingerprint,StringComparison.OrdinalIgnoreCase))throw new CryptographicException("APK signer mismatch.");
            File.Copy(dest,file,true);
        }finally{Directory.Delete(temp,true);}
    }
    public static string VerifyFolder(string root){
        var data=File.ReadAllBytes(Path.Combine(root,Meta,"manifest.json"));var sig=File.ReadAllBytes(Path.Combine(root,Meta,"manifest.p7s"));
        var cms=new SignedCms(new ContentInfo(data),true);cms.Decode(sig);cms.CheckSignature(true);
        var m=JsonSerializer.Deserialize<Manifest>(data)??throw new InvalidDataException("Invalid manifest.");
        if(m.Format!="MC1271-SHA256-CMS-v1"||cms.SignerInfos.Count!=1||cms.SignerInfos[0].Certificate?.Thumbprint!=m.Thumbprint)throw new CryptographicException("Manifest signer mismatch.");
        var all=Directory.GetFiles(root,"*",SearchOption.AllDirectories); if(all.Any(f=>Reserved(Rel(root,f))&&!Rel(root,f).StartsWith(Meta+"/",StringComparison.Ordinal)))throw new CryptographicException("Nested signature directory."); var actual=all.Where(f=>!Reserved(Rel(root,f))).ToDictionary(f=>Rel(root,f),StringComparer.Ordinal);
        if(actual.Count!=m.Files.Length)throw new CryptographicException("File count mismatch.");
        foreach(var row in m.Files){if(!actual.Remove(row.Path,out var f)||new FileInfo(f).Length!=row.Bytes||Hash(f)!=row.Sha256)throw new CryptographicException("Modified or missing file: "+row.Path);}
        if(actual.Count!=0)throw new CryptographicException("Unexpected files.");
        if(Directory.GetFiles(Path.Combine(root,Meta),"*",SearchOption.AllDirectories).Length!=2)throw new CryptographicException("Unexpected signature metadata.");
        bool trusted;try{cms.CheckSignature(false);trusted=true;}catch(CryptographicException){trusted=false;}
        return $"Integrity verified: {m.Files.Length}; {m.Subject}; {m.Thumbprint}; certificate trust: {(trusted?"trusted":"not confirmed")}";
    }
    public static string VerifyZip(string file){string work=Temp();try{Extract(file,work,true);return VerifyFolder(work);}finally{Directory.Delete(work,true);}}
}




