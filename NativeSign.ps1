$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$q=[Console]::In.ReadToEnd() | ConvertFrom-Json
$c=$null
try {
  $c=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String([string]$q.Pfx),[string]$q.Password,[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
  if(!$c.HasPrivateKey){throw 'Certificate does not contain a private key.'}
  $result=@(foreach($f in $q.Files){
    try{
      $a=@{LiteralPath=[string]$f;Certificate=$c;HashAlgorithm='SHA256';IncludeChain='NotRoot';ErrorAction='Stop'}
      if($q.Timestamp){$a.TimestampServer=[string]$q.Timestamp}
      $null=Set-AuthenticodeSignature @a
      $s=Get-AuthenticodeSignature -LiteralPath $f
      $match=$s.SignerCertificate -and $s.SignerCertificate.Thumbprint -eq $c.Thumbprint
      [pscustomobject]@{Path=$f;Status=[string]$s.Status;Match=[bool]$match;Timestamped=[bool]$s.TimeStamperCertificate;Error=''}
    }catch{[pscustomobject]@{Path=$f;Status='Failed';Match=$false;Timestamped=$false;Error=$_.Exception.GetType().Name + ": " + $_.Exception.Message}}
  })
  ConvertTo-Json -InputObject $result -Compress
} finally {if($c){$c.Dispose()};$q=$null}


