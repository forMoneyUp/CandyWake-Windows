param([Parameter(Mandatory=$true)][string]$Stage)
$ErrorActionPreference='Stop'
Add-Type @"
using System;
using System.Diagnostics;
using System.Text;
using System.Runtime.InteropServices;
public static class CandyWakeInstanceTest {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint id,EnumProc cb,IntPtr l);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int n);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  public static IntPtr Window(Process p) {
    p.Refresh(); if(p.HasExited)return IntPtr.Zero;IntPtr found=IntPtr.Zero;
    foreach(ProcessThread t in p.Threads) {
      EnumThreadWindows((uint)t.Id,(h,l)=>{var s=new StringBuilder(256);GetClassName(h,s,s.Capacity);
         if(s.ToString().StartsWith("CandyWake.Window.",StringComparison.Ordinal)){found=h;return false;}return true;},IntPtr.Zero);
      if(found!=IntPtr.Zero)break;
    }return found;
  }
}
"@
$root=Split-Path -Parent $Stage
$fixture=Join-Path $root ("instance-test-"+[guid]::NewGuid().ToString("N"))
$dirs=@("$fixture\A","$fixture\B")
$all=[System.Collections.Generic.List[System.Diagnostics.Process]]::new()
function Start-Fixture($dir,$arch) {
  $p=Start-Process -FilePath "$dir\CandyWake-$arch.exe" -ArgumentList '--instance-smoke' -WorkingDirectory $dir -WindowStyle Hidden -PassThru
  $all.Add($p);return $p
}
function Wait-Window($p) {
  $deadline=[DateTime]::UtcNow.AddSeconds(10)
  do {if($p.HasExited){throw "primary unexpectedly exited $($p.ExitCode)"};$w=[CandyWakeInstanceTest]::Window($p);if($w -ne [IntPtr]::Zero){return $w};Start-Sleep -Milliseconds 30}while([DateTime]::UtcNow -lt $deadline)
  throw 'main window not created'
}
function Close-Fixture($p) {
  if($p.HasExited){return};$w=Wait-Window $p
  if(![CandyWakeInstanceTest]::PostMessage($w,0x10,[IntPtr]::Zero,[IntPtr]::Zero)){throw 'WM_CLOSE failed'}
  if(!$p.WaitForExit(10000) -or $p.ExitCode -ne 0){throw 'normal exit failed'}
}
try {
  foreach($dir in $dirs){New-Item -ItemType Directory -Path $dir -Force | Out-Null;foreach($arch in @('x64','x86')){Copy-Item -LiteralPath "$Stage\CandyWake-$arch.exe" -Destination "$dir\CandyWake-$arch.exe"}}
  foreach($arch in @('x64','x86')){
    $other=if($arch -eq 'x64'){'x86'}else{'x64'}
    $a=Start-Fixture $dirs[0] $arch;$w=Wait-Window $a
    foreach($second in @($arch,$other)){
      $b=Start-Fixture $dirs[0] $second
      if(!$b.WaitForExit(10000) -or $b.ExitCode -ne 0 -or $a.HasExited -or [CandyWakeInstanceTest]::Window($a) -ne $w){throw "duplicate $arch -> $second failed"}
      Write-Output "PASS $arch -> $second duplicate exits, same primary window"
    }
    $independent=Start-Fixture $dirs[1] $other;$iw=Wait-Window $independent
    if($iw -eq $w -or $a.HasExited){throw 'independent directory failed'}
    Write-Output "PASS separate directory can run independently"
    Close-Fixture $independent;Close-Fixture $a
    if(Test-Path -LiteralPath "$($dirs[0])\CandyWake.devices.json.instance-smoke.lock"){throw 'data lock remains'}
  }
  $race=@((Start-Fixture $dirs[0] 'x64'),(Start-Fixture $dirs[0] 'x86'),(Start-Fixture $dirs[0] 'x64'),(Start-Fixture $dirs[0] 'x86'))
  $deadline=[DateTime]::UtcNow.AddSeconds(12)
  do {$remaining=@($race | Where-Object {!$_.HasExited});if($remaining.Count -eq 1){break};Start-Sleep -Milliseconds 30}while([DateTime]::UtcNow -lt $deadline)
  if($remaining.Count -ne 1 -or @($race | Where-Object {$_.HasExited -and $_.ExitCode -ne 0}).Count){throw 'simultaneous startup failed'}
  $null=Wait-Window $remaining[0];Write-Output 'PASS four simultaneous cross-arch launches leave exactly one primary'
  Close-Fixture $remaining[0]
  $again=Start-Fixture $dirs[0] 'x86';$null=Wait-Window $again;Close-Fixture $again;Write-Output 'PASS normal close releases locks and relaunch succeeds'
  foreach($dir in $dirs){if(Test-Path -LiteralPath "$dir\CandyWake.devices.json"){throw 'unexpected production store'};if(Test-Path -LiteralPath "$dir\CandyWake.devices.json.instance-smoke.lock"){throw 'lock remains'}}
}finally {
  foreach($p in $all){if(!$p.HasExited){try{Close-Fixture $p}catch{Write-Warning $_}}}
  foreach($dir in $dirs){foreach($arch in @('x64','x86')){if(Test-Path -LiteralPath "$dir\CandyWake-$arch.exe"){Remove-Item -LiteralPath "$dir\CandyWake-$arch.exe"}};if(Test-Path -LiteralPath $dir){Remove-Item -LiteralPath $dir}}
  if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture}
}