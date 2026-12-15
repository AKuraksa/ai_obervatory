#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidateSet('Capture','Preserved','Drained')][string]$Mode,
 [Parameter(Mandatory)][string]$PrivateFile,[switch]$SyntheticOnly)
$ErrorActionPreference='Stop'
if(!$SyntheticOnly -or !(Test-Path HKLM:\SOFTWARE\ObservatoryLab22)){throw 'Only for synthetic guest tests'}
$record=Get-ItemProperty 'Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
if(!$record.Queue){throw 'Queue not initialized'}
$queue=[Text.Encoding]::UTF8.GetString($record.Queue) | ConvertFrom-Json
if(!$queue.Owner -or $queue.Owner -cne $record.Handle){throw 'Queue owner mismatch'}
$sha=[Security.Cryptography.SHA256]::Create()
try{
 $current=@(foreach($item in $queue.Items){
  $uuid=([guid]$item.Id).ToString('D')
  [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($uuid))).Replace('-','').ToLowerInvariant()
 })
}finally{$sha.Dispose()}
if($current.Count -gt 256 -or @($current|Sort-Object -Unique).Count -ne $current.Count){throw 'Invalid queue cardinality'}
if($Mode -eq 'Capture'){
 if(!$current.Count){throw 'Expected offline backlog'}
 $stream=[IO.File]::Open($PrivateFile,'CreateNew','Write','None')
 try{$data=[Text.Encoding]::ASCII.GetBytes(($current -join [char]10)+[char]10);$stream.Write($data,0,$data.Length)}
 finally{$stream.Dispose()}
}else{
 $saved=@(Get-Content -LiteralPath $PrivateFile)
 if(!$saved.Count -or $saved.Count -gt 256 -or ($saved -cnotmatch '^[a-f0-9]{64}$')){throw 'Invalid baseline'}
 $left=@($saved|Where-Object {$current -ccontains $_}).Count
 if(($Mode -eq 'Preserved' -and $left -ne $saved.Count) -or ($Mode -eq 'Drained' -and $left)){throw 'Backlog reconciliation failed'}
}
[pscustomobject]@{Stage=$Mode;Pending=$current.Count;QueueBytes=$record.Queue.Length;Retry=$queue.Attempt;Next=$queue.Next}
