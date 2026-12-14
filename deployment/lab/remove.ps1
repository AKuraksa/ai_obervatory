param([switch]$DisposableVM,[switch]$Machine)
$ErrorActionPreference='Stop'
if(!$DisposableVM){throw 'Lab VM only'}
$root='C:\ObservatoryLab'
$cfg=Get-Content -Raw -LiteralPath "$root\deployment.json" | ConvertFrom-Json
$id=$cfg.id
if($id -cnotmatch '^[a-p]{32}$'){throw 'Unexpected deployment'}
function Remove-LabDirectory([string]$PathToRemove){
 $actual=(Resolve-Path -LiteralPath $PathToRemove).ProviderPath
 if($actual -ne $PathToRemove -or ((Get-Item -Force -LiteralPath $actual).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected directory'}
 if(Get-ChildItem -LiteralPath $actual -Recurse -Force -Attributes ReparsePoint){throw 'Review reparse points or restore the VM snapshot'}
 Remove-Item -LiteralPath $actual -Force -Recurse
}
if(!$Machine){
 $base=Join-Path $env:LOCALAPPDATA "ObservatoryLab-$id"
 if(Test-Path -LiteralPath $base){
  if((Get-Item -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected parent'}
  foreach($d in Get-ChildItem -Directory -LiteralPath $base){
   if($d.Name -notmatch '^(chrome|msedge)-([1-9]|1[0-6])$' -or (Get-Content -Raw -LiteralPath (Join-Path $d.FullName 'lab-owner')) -ne $id){throw 'Unrecognized profile'}
   Remove-LabDirectory (Join-Path $base $d.Name)
  }
  if(!(Get-ChildItem -LiteralPath $base -Force)){Remove-Item -LiteralPath $base}
 }
 exit
}
if(![Environment]::Is64BitProcess){throw 'Use 64-bit PowerShell'}
if(Test-Path -LiteralPath "$root\hosts-entry.txt"){
 $file=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
 $line=[IO.File]::ReadAllText("$root\hosts-entry.txt")
 if(!$line.EndsWith("# OBS-$id`r`n") -or $line -notmatch '^\r\n[0-9.]+ [a-z0-9.-]+ # OBS-[a-p]{32}\r\n\z'){throw 'Unexpected hosts entry'}
 $bytes=[IO.File]::ReadAllBytes($file)
 $suffix=[Text.Encoding]::ASCII.GetBytes($line)
 if($bytes.Length -lt $suffix.Length -or [Text.Encoding]::ASCII.GetString($bytes,$bytes.Length-$suffix.Length,$suffix.Length) -cne $line){throw 'Hosts file changed. Restore snapshot or review manually.'}
 $stream=[IO.File]::Open($file,'Open','Write','None')
 try {$stream.SetLength($bytes.Length-$suffix.Length)} finally {$stream.Dispose()}
 Remove-Item -LiteralPath "$root\hosts-entry.txt"
}
foreach($vendor in 'Google\Chrome','Microsoft\Edge'){
 $p="HKLM:\SOFTWARE\Policies\$vendor\3rdparty\extensions\$id\policy"
 if(Test-Path -LiteralPath $p){
  $old=Get-ItemProperty -LiteralPath $p
  if($old.Authority -ne $cfg.policy.Authority -or $old.Scope -ne 'fleet'){throw 'Unexpected policy'}
  foreach($field in 'Enabled','Scope','Authority'){Remove-ItemProperty -LiteralPath $p -Name $field}
  if((Get-Item -LiteralPath $p).ValueCount -eq 0 -and (Get-Item -LiteralPath $p).SubKeyCount -eq 0){Remove-Item -LiteralPath $p}
 }
}
Remove-LabDirectory $root
