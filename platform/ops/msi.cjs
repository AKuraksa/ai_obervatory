const fs=require('node:fs'),path=require('node:path'),{execFileSync:run}=require('node:child_process');
const wix=path.resolve(process.argv[2]),dir=path.resolve(__dirname,'../dist');
process.chdir(dir);
const version=process.env.MSI_VERSION||'0.2.4';
if(!/^\d+\.\d+\.\d+$/.test(version))throw Error('version');
const files=fs.readdirSync('native').sort();
if(!['Endpoint.exe','Endpoint.dll','coreclr.dll','hostfxr.dll','LICENSE.TXT','THIRD-PARTY-NOTICES.TXT'].every(f=>files.includes(f)))throw Error('Incomplete runtime');
const service='<ServiceInstall Id="Sensor" Name="AIObservatory" DisplayName="AI Observatory Endpoint" Description="Checks approved AI application presence under organizational policy." Account="NT AUTHORITY\\LocalService" Arguments="--service" Type="ownProcess" Start="auto" ErrorControl="normal"/><ServiceControl Id="Changes" Name="AIObservatory" Start="install" Stop="both" Remove="uninstall" Wait="yes"/>';
const events='<RegistryKey Root="HKLM" Key="SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\AIObservatory"><RegistryValue Name="EventMessageFile" Type="expandable" Value="%SystemRoot%\\System32\\EventCreate.exe"/><RegistryValue Name="TypesSupported" Type="integer" Value="7"/></RegistryKey>';
const components=files.map((f,i)=>{
 if(!/^[a-z0-9._-]+$/i.test(f))throw Error('Unexpected published file');
 return '<Component Id="C'+i+'" Guid="*" Win64="yes"><File Id="F'+i+'" Source="native\\'+f+'" KeyPath="yes" Checksum="yes"/>'+(f==='Endpoint.exe'?service+events:'')+'</Component>';
});
fs.writeFileSync('product.wxs','<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi"><Product Id="*" Name="AI Observatory Endpoint" Language="1033" Version="'+version+'" Manufacturer="AI Observatory" UpgradeCode="D6FD3088-B7EA-441D-9682-3459E4B45854"><Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64"/><MajorUpgrade DowngradeErrorMessage="A newer build is installed."/><MediaTemplate EmbedCab="yes"/><Condition Message="64-bit Windows required">Installed OR VersionNT64</Condition><Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFiles64Folder"><Directory Id="INSTALLDIR" Name="AI Observatory">'+components.join('')+'</Directory></Directory></Directory><Feature Id="Endpoint" Level="1">'+files.map((_,i)=>'<ComponentRef Id="C'+i+'"/>').join('')+'</Feature><UIRef Id="WixUI_Minimal"/><WixVariable Id="WixUILicenseRtf" Value="notice.rtf"/></Product></Wix>');
fs.writeFileSync('notice.rtf','{\\rtf1 AI Observatory - Apache 2.0. Synthetic development only. This installs a visible LocalService probe for approved AI software. Requires independent policy and enrollment. Review PRIVACY.md before installation.}');
run(path.join(wix,'candle.exe'),['-nologo','-arch','x64','product.wxs'],{stdio:'inherit'});
run(path.join(wix,'light.exe'),['-nologo','-ext','WixUIExtension','-sval','-out','AIObservatory-x64.msi','product.wixobj'],{stdio:'inherit'});
