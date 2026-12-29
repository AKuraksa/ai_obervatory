<#
  AI Observatory: odinstalace agenta (GPO startup skript nebo ručně jako správce).
  Odstraní službu, program, naplánovanou úlohu aktualizace, konfiguraci v registru (včetně klíče stanice) i logy.
  Po nové instalaci má stanice nový klíč: na serveru je potřeba zrušit její starou vazbu.
  Při nasazení přes GPO nahraďte tímto skriptem Install-AOAgent.ps1, jinak by úloha agenta znovu nainstalovala.
#>
Unregister-ScheduledTask -TaskPath '\AI Observatory\' -TaskName 'Update' -Confirm:$false -ErrorAction SilentlyContinue
$exe = Join-Path $env:ProgramFiles 'AIObservatory\ao-agent.exe'
if (Test-Path -LiteralPath $exe) {
    $tmp = Join-Path $env:TEMP 'ao-agent-remove.exe'
    Copy-Item -LiteralPath $exe -Destination $tmp -Force
    & $tmp uninstall --purge
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'AIObservatory') -Recurse -Force -ErrorAction SilentlyContinue
