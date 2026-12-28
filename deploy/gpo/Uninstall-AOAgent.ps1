<#
  AI Observatory: odinstalace agenta (GPO startup skript nebo ručně jako správce).
  Odstraní službu, program, konfiguraci v registru i logy.
#>
$exe = Join-Path $env:ProgramFiles 'AIObservatory\ao-agent.exe'
if (Test-Path -LiteralPath $exe) {
    $tmp = Join-Path $env:TEMP 'ao-agent-remove.exe'
    Copy-Item -LiteralPath $exe -Destination $tmp -Force
    & $tmp uninstall --purge
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'AIObservatory') -Recurse -Force -ErrorAction SilentlyContinue
